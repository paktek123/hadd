// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package rediscommand decides which Redis commands a proxied session may send
// (docs/rfc/redis-targets.md). Only listed commands pass, so that a session
// cannot change its user, read passwords, run scripts, administer the server or
// switch the connection into a mode without one reply per command.
package rediscommand

import "strings"

// Other is the audit name of a command that is not listed.
const Other = "other"

var allowed = set(`
	get set setnx setex psetex mget mset msetnx append strlen getrange setrange
	getset getdel getex incr decr incrby decrby incrbyfloat substr lcs
	setbit getbit bitcount bitpos bitop bitfield bitfield_ro
	del unlink exists expire pexpire expireat pexpireat ttl pttl persist
	expiretime pexpiretime type rename renamenx copy move touch keys scan
	randomkey dump restore sort sort_ro dbsize flushdb flushall
	hget hset hsetnx hmset hmget hgetall hdel hexists hkeys hvals hlen hstrlen
	hincrby hincrbyfloat hscan hrandfield hexpire hpexpire hexpireat hpexpireat
	httl hpttl hexpiretime hpexpiretime hpersist hgetdel hgetex hsetex
	lpush rpush lpushx rpushx lpop rpop llen lrange lindex lset lrem ltrim
	linsert lpos lmove rpoplpush lmpop blpop brpop blmove brpoplpush blmpop
	sadd srem smembers sismember smismember scard spop srandmember smove sunion
	sinter sdiff sunionstore sinterstore sdiffstore sintercard sscan
	zadd zrem zscore zmscore zincrby zcard zcount zlexcount zrange
	zrangebyscore zrangebylex zrevrange zrevrangebyscore zrevrangebylex
	zrangestore zrank zrevrank zpopmin zpopmax zmpop bzpopmin bzpopmax bzmpop
	zremrangebyrank zremrangebyscore zremrangebylex zunion zinter zdiff
	zunionstore zinterstore zdiffstore zintercard zrandmember zscan
	pfadd pfcount pfmerge
	geoadd geopos geodist geohash georadius georadius_ro georadiusbymember
	georadiusbymember_ro geosearch geosearchstore
	xadd xlen xrange xrevrange xread xreadgroup xgroup xack xpending xclaim
	xautoclaim xdel xtrim xinfo xsetid
	ping echo select time info multi exec discard watch unwatch quit publish
	pubsub command hello
`)

// subcommands are the commands of which only some subcommands are allowed.
var subcommands = map[string]map[string]bool{
	"client": set("setname setinfo getname id info"),
	"acl":    set("whoami cat"),
	"memory": set("usage"),
	"object": set("encoding freq idletime refcount"),
}

func set(names string) map[string]bool {
	out := map[string]bool{}
	for _, n := range strings.Fields(names) {
		out[n] = true
	}
	return out
}

// lower lowers ASCII letters only, as the server does.
func lower(b []byte) string {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return string(out)
}

// Known reports whether name is an audit name that Check returns.
func Known(name string) bool {
	if name == Other || allowed[name] {
		return true
	}
	command, sub, ok := strings.Cut(name, " ")
	return ok && subcommands[command][sub]
}

// Check returns the audit name of a command, which is Other when it is not
// listed, and whether the session may send it.
func Check(args [][]byte) (name string, ok bool) {
	// No listed name is longer, and the client chooses the length.
	const longest = 32
	if len(args) == 0 || len(args[0]) > longest {
		return Other, false
	}
	command := lower(args[0])
	if subs, has := subcommands[command]; has {
		if len(args) < 2 || len(args[1]) > longest {
			return Other, false
		}
		sub := lower(args[1])
		if !subs[sub] {
			return Other, false
		}
		return command + " " + sub, true
	}
	if !allowed[command] {
		return Other, false
	}
	if command == "hello" && !plainHello(args[1:]) {
		return command, false
	}
	return command, true
}

// plainHello reports whether HELLO only chooses the protocol version and the
// client name. Its AUTH option would change the user.
func plainHello(args [][]byte) bool {
	if len(args) == 0 {
		return true
	}
	if v := string(args[0]); v != "2" && v != "3" {
		return false
	}
	return len(args) == 1 || len(args) == 3 && lower(args[1]) == "setname"
}
