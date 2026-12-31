// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Download of an uploaded session recording: an ssh one as an asciicast, an
// rdp one as pictures of the screen.

package session_recordings

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/storagebuckets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/event"
	pb "github.com/paktek123/hadd/internal/gen/controller/api"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/rdpbitmap/sandbox"
	"github.com/paktek123/hadd/internal/recording/playback"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/paktek123/hadd/internal/types/resource"
	"google.golang.org/genproto/googleapis/api/httpbody"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// rdpExports bounds the rdp recordings converted at once. Each conversion has
// a sandbox with a large memory limit.
var rdpExports = make(chan struct{}, 2)

const (
	asciicastMimeType = "application/x-asciicast"
	imagesMimeType    = "application/zip"
	stateAvailable    = "available"
	downloadChunkSize = 64 << 10
)

// Storage is what a download needs to read a recording from its bucket.
type Storage struct {
	// Buckets returns the storage bucket repository.
	Buckets common.PluginStorageBucketRepoFactory
	// Plugins holds the storage plugin clients by plugin id.
	Plugins map[string]plgpb.StoragePluginServiceClient
}

// Download sends the terminal output of an ssh recording as an asciicast, or
// the screen of an rdp recording as a zip of pictures. The id is that of a
// recording or of its session. The whole recording is read and verified before
// anything is sent.
func (s Service) Download(req *pbs.DownloadRequest, stream pbs.SessionRecordingService_DownloadServer) error {
	if err := s.download(req, stream); err != nil {
		return sendError(stream, err)
	}
	return nil
}

// sendError answers a refused download with the API error and its HTTP status.
// The gateway's error handler does not run for a streaming call, so without
// this the caller would get a generic error. An error raised once content has
// been sent is returned as it is.
func sendError(stream pbs.SessionRecordingService_DownloadServer, err error) error {
	var sent sendFailed
	if errors.As(err, &sent) {
		return sent.error
	}
	var apiErr *handlers.ApiError
	if !errors.As(err, &apiErr) {
		event.WriteError(stream.Context(), "session_recordings.(Service).Download", errors.New("internal error during download"))
		apiErr = &handlers.ApiError{Status: http.StatusInternalServerError, Inner: &pb.Error{Kind: codes.Internal.String()}}
	}
	body, merr := handlers.JSONMarshaler().Marshal(apiErr.Inner)
	if merr != nil {
		return merr
	}
	if herr := stream.SetHeader(metadata.Pairs(handlers.StatusCodeHeader, strconv.Itoa(int(apiErr.Status)))); herr != nil {
		return herr
	}
	return stream.Send(&httpbody.HttpBody{ContentType: "application/json", Data: body})
}

// sendFailed marks an error of the stream itself.
type sendFailed struct{ error }

func (s Service) download(req *pbs.DownloadRequest, stream pbs.SessionRecordingService_DownloadServer) error {
	const op = "session_recordings.(Service).Download"
	ctx := stream.Context()
	id := handlers.Id(req.GetId())
	if !handlers.ValidId(id, globals.SessionRecordingPrefix) && !handlers.ValidId(id, globals.SessionPrefix) {
		return handlers.InvalidArgumentErrorf("Improperly formatted identifier.", map[string]string{globals.IdField: "Must be a session recording id or a session id."})
	}
	mimeType := req.GetMimeType()
	if mimeType != "" && mimeType != asciicastMimeType && mimeType != imagesMimeType {
		return handlers.InvalidArgumentErrorf("Unsupported format.", map[string]string{"mime_type": "Only application/x-asciicast, for ssh recordings, and application/zip, for rdp recordings, are supported."})
	}
	repo, err := s.repoFn()
	if err != nil {
		return err
	}
	rec, err := repo.Lookup(ctx, req.GetId())
	if err != nil {
		return err
	}
	if rec == nil {
		return handlers.NotFoundError()
	}
	isSsh, err := repo.IsSshRecording(ctx, rec.PublicId)
	if err != nil {
		return err
	}
	// The download action was made for ssh recordings. Any other recording,
	// which is an rdp one, needs a grant that names download-rdp.
	needs := action.DownloadRdp
	if isSsh {
		needs = action.Download
	}
	authResults := auth.Verify(ctx, resource.SessionRecording,
		auth.WithAction(needs), auth.WithId(rec.PublicId), auth.WithScopeId(rec.ScopeId))
	if authResults.Error != nil {
		return authResults.Error
	}
	switch {
	case isSsh && mimeType == imagesMimeType:
		return handlers.InvalidArgumentErrorf("Unsupported format.", map[string]string{"mime_type": "The recording of an ssh target downloads as application/x-asciicast."})
	case !isSsh && mimeType == asciicastMimeType:
		return handlers.InvalidArgumentErrorf("Unsupported format.", map[string]string{"mime_type": "The recording of an rdp target downloads as application/zip."})
	}
	if rec.State != stateAvailable {
		return handlers.ConflictErrorf("The recording has not been uploaded and verified, so it cannot be downloaded.")
	}
	sessionId, err := repo.RecordedSessionId(ctx, rec.PublicId)
	if err != nil {
		return err
	}
	if sessionId == "" {
		return handlers.ConflictErrorf("The session of this recording is not known, so it cannot be downloaded.")
	}
	bsrWrapper := s.kms.GetExternalWrappers(ctx).Bsr()
	if bsrWrapper == nil {
		return handlers.ConflictErrorf(`The controller has no kms with the purpose "bsr", which is needed to read recordings.`)
	}

	// The bitmaps of an rdp recording are only decoded in the sandbox.
	var decoder *sandbox.Decoder
	if !isSsh {
		select {
		case rdpExports <- struct{}{}:
			defer func() { <-rdpExports }()
		default:
			return handlers.ConflictErrorf("The controller is converting other rdp recordings. Try again later.")
		}
		decoder, err = sandbox.New(ctx)
		switch {
		case errors.Is(err, sandbox.ErrNotBuilt):
			return handlers.ConflictErrorf("This controller was built without the rdp recording decoder, so rdp recordings can not be downloaded.")
		case err != nil:
			return err
		}
		defer func() { _ = decoder.Close(context.WithoutCancel(ctx)) }()
	}

	fetch, err := s.fetcher(ctx, rec.StorageBucketId)
	if err != nil {
		event.WriteError(ctx, op, errors.New("the storage bucket of the recording is not usable"), event.WithInfo("session_recording_id", rec.PublicId))
		return handlers.ConflictErrorf("The storage bucket of the recording cannot be read.")
	}

	// The download goes to an unlinked file first, so that a recording that
	// fails verification sends nothing.
	out, err := os.CreateTemp("", "hadd-download-*")
	if err != nil {
		return err
	}
	defer out.Close()
	if err := os.Remove(out.Name()); err != nil {
		return err
	}
	buffered := bufio.NewWriter(out)
	contentType := asciicastMimeType
	stored, unwrap := playback.NewFS(sessionId, fetch), playback.Unwrapper(ctx, bsrWrapper, sessionId)
	if isSsh {
		err = playback.Asciicast(ctx, stored, sessionId, unwrap, buffered)
	} else {
		contentType = imagesMimeType
		err = playback.Images(ctx, stored, sessionId, unwrap, decoder, buffered)
	}
	switch {
	case errors.Is(err, playback.ErrNoImages):
		return handlers.ConflictErrorf("The recording has no screen updates.")
	case errors.Is(err, playback.ErrUnsupportedGraphics):
		return handlers.ConflictErrorf("The recording has graphics that can not be converted.")
	case errors.Is(err, playback.ErrImagesTooLarge):
		return handlers.ConflictErrorf("The pictures of the recording are too large to download.")
	case !isSsh && ctx.Err() != nil:
		return handlers.ConflictErrorf("The recording could not be converted within the time of the request.")
	case errors.Is(err, playback.ErrNoTerminal):
		return handlers.ConflictErrorf("The recording has no terminal output: the session ran no shell or command.")
	case err != nil:
		// The cause is not logged or returned: a plugin error can echo the
		// request, which holds the bucket credential.
		event.WriteError(ctx, op, errors.New("the recording could not be read and verified"), event.WithInfo("session_recording_id", rec.PublicId))
		return handlers.ConflictErrorf("The recording could not be read and verified.")
	}
	if err := buffered.Flush(); err != nil {
		return err
	}
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		return err
	}
	buf := make([]byte, downloadChunkSize)
	for {
		n, err := out.Read(buf)
		if n > 0 {
			if serr := stream.Send(&httpbody.HttpBody{ContentType: contentType, Data: buf[:n]}); serr != nil {
				return sendFailed{serr}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return sendFailed{err}
		}
	}
}

// fetcher returns a function that reads objects of the storage bucket through
// its plugin.
func (s Service) fetcher(ctx context.Context, bucketId string) (playback.Fetch, error) {
	if s.storage.Buckets == nil {
		return nil, errors.New("no storage bucket repository")
	}
	repo, err := s.storage.Buckets()
	if err != nil {
		return nil, err
	}
	sb, err := repo.LookupStorageBucket(ctx, bucketId)
	if err != nil {
		return nil, err
	}
	client := s.storage.Plugins[sb.GetPluginId()]
	if client == nil {
		return nil, errors.New("the storage plugin is not enabled")
	}
	attrs := &structpb.Struct{}
	if err := proto.Unmarshal(sb.GetAttributes(), attrs); err != nil {
		return nil, err
	}
	secret, err := repo.LookupStorageBucketSecret(ctx, bucketId)
	if err != nil {
		return nil, err
	}
	defer secret.Release()
	secrets := &structpb.Struct{}
	if err := proto.Unmarshal(secret.Bytes(), secrets); err != nil || len(secrets.GetFields()) == 0 {
		return nil, errors.New("the storage bucket credential cannot be read")
	}
	bucket := &storagebuckets.StorageBucket{
		Id:           sb.GetPublicId(),
		BucketName:   sb.GetBucketName(),
		BucketPrefix: sb.GetBucketPrefix(),
		Attributes:   attrs,
		Secrets:      secrets,
	}
	return func(ctx context.Context, key string) (io.ReadCloser, error) {
		ctx, cancel := context.WithCancel(ctx)
		objects, err := client.GetObject(ctx, &plgpb.GetObjectRequest{Bucket: bucket, Key: path.Clean(key)})
		if err != nil {
			cancel()
			return nil, err
		}
		return &objectReader{stream: objects, cancel: cancel}, nil
	}, nil
}

// objectReader reads the chunks of a GetObject stream.
type objectReader struct {
	stream plgpb.StoragePluginService_GetObjectClient
	cancel context.CancelFunc
	rest   []byte
}

func (r *objectReader) Read(p []byte) (int, error) {
	for len(r.rest) == 0 {
		chunk, err := r.stream.Recv()
		if err != nil {
			return 0, err
		}
		r.rest = chunk.GetFileChunk()
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

func (r *objectReader) Close() error {
	r.cancel()
	return nil
}
