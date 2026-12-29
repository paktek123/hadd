-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(3);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  insert into target_rdp
    (project_id, public_id, name)
  values
    ('p____bwidget', 'trdp______wb', 'Big Widget RDP TLS Target');

  select is(ca_certificate, '') from target_all_subtypes where public_id = 'trdp______wb';

  update target_rdp
     set tls_server_name = 'win.example.com', ca_certificate = 'pem'
   where public_id = 'trdp______wb';

  select is(tls_server_name, 'win.example.com') from target_all_subtypes where public_id = 'trdp______wb';
  select is(ca_certificate,  'pem')             from target_all_subtypes where public_id = 'trdp______wb';

  select * from finish();
rollback;
