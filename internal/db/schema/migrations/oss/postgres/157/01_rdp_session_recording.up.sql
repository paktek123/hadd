-- Copyright IBM Corp. 2020, 2026
-- SPDX-License-Identifier: BUSL-1.1

-- Changed by hadd contributors: recording records can be of rdp targets as
-- well as ssh targets. The function is adapted from
-- 71/11_session_recording.up.sql and the view from
-- 92/01_host_plugin_catalog_worker_filter.up.sql.

begin;

  -- The target of a recording is now any target history row. A history row with
  -- recordings still can not be deleted.
  alter table recording_session
    drop constraint target_ssh_hst_fk,
    add constraint target_history_base_fk
      foreign key (target_hst_id)
        references target_history_base (history_id)
        on delete restrict
        on update cascade;

  -- replaces 71/11_session_recording.up.sql
  create or replace function insert_session_recording() returns trigger
  as $$
  declare
    _session session%rowtype;
    _host host%rowtype;
  begin
    if new.session_id is null then
      raise exception 'a new recorded session must have a session_id';
    end if;
    if new.state is not null and new.state != 'started' then
      raise exception 'state can only be set to ''started'' on insert';
    end if;

    select * into strict _session
      from session
     where public_id = new.session_id;

    new.endpoint = _session.endpoint;

    select history_id into strict new.user_hst_id
      from iam_user_hst
     where public_id = _session.user_id
       and valid_range @> current_timestamp;

    select iam_scope_hst.history_id into strict new.user_scope_hst_id
      from iam_scope_hst
     where public_id = (select scope_id
                          from iam_user
                         where public_id = _session.user_id)
       and valid_range @> current_timestamp;

    select history_id into strict new.target_project_hst_id
      from iam_scope_hst
     where public_id = _session.project_id
       and valid_range @> current_timestamp;

    select history_id into strict new.target_hst_id
      from (
        select history_id
          from target_ssh_hst
         where public_id = _session.target_id
           and valid_range @> current_timestamp
         union all
        select history_id
          from target_rdp_hst
         where public_id = _session.target_id
           and valid_range @> current_timestamp
        ) as t;

    select * into _host
      from host
     where public_id = (select host_id
                          from session_host_set_host
                         where session_id = _session.public_id);

      case when found then
        select history_id into strict new.host_hst_id
          from (
            select history_id
              from static_host_hst
             where public_id = _host.public_id
               and valid_range @> current_timestamp
             union
            select history_id
              from host_plugin_host_hst
             where public_id = _host.public_id
               and valid_range @> current_timestamp
            ) as h;
        select history_id into strict new.host_catalog_hst_id
          from (
            select history_id
              from static_host_catalog_hst
             where public_id = _host.catalog_id
               and valid_range @> current_timestamp
             union
            select history_id
              from host_plugin_catalog_hst
             where public_id = _host.catalog_id
               and valid_range @> current_timestamp
            ) as h;
      else
        select history_id into strict new.host_hst_id
          from no_host_history;
        select history_id into strict new.host_catalog_hst_id
          from no_host_catalog_history;
      end case;

    return new;
  end;
  $$ language plpgsql;

  -- replaces 92/01_host_plugin_catalog_worker_filter.up.sql
  drop view session_recording_aggregate;
  create view session_recording_aggregate as
    select
      rs.public_id,
      rs.storage_bucket_id,
      rs.session_id,
      rs.create_time,
      rs.update_time,
      rs.start_time,
      rs.end_time,
      rs.state,
      rs.error_details,
      rs.endpoint,
      rs.retain_until,
      rs.delete_after,
      rs.target_org_id,
      sb.scope_id as storage_bucket_scope_id,
      -- fields that cover the user fields at creation time
      uh.public_id as user_history_public_id,
      uh.name as user_history_name,
      uh.description as user_history_description,
      uh.scope_id as user_history_scope_id,
      -- fields that cover the user's scope information at creation time
      ush.public_id as user_scope_history_public_id,
      ush.name as user_scope_history_name,
      ush.description as user_scope_history_description,
      ush.type as user_scope_history_type,
      ush.parent_id as user_scope_history_parent_id,
      ush.primary_auth_method_id as user_scope_history_primary_auth_method_id,
      -- fields that cover the target fields at creation time
      th.public_id as target_history_public_id,
      th.name as target_history_name,
      th.description as target_history_description,
      th.default_port as target_history_default_port,
      th.session_max_seconds as target_history_session_max_seconds,
      th.session_connection_limit as target_history_session_connection_limit,
      th.worker_filter as target_history_worker_filter,
      th.ingress_worker_filter as target_history_ingress_worker_filter,
      th.egress_worker_filter as target_history_egress_worker_filter,
      th.default_client_port as target_history_default_client_port,
      th.enable_session_recording as target_history_enable_session_recording,
      th.storage_bucket_id as target_history_storage_bucket_id,
      th.type as target_history_type,
      -- fields that cover the target's scope information at creation time
      tsh.public_id as target_scope_history_public_id,
      tsh.name as target_scope_history_name,
      tsh.description as target_scope_history_description,
      tsh.type as target_scope_history_type,
      tsh.parent_id as target_scope_history_parent_id,
      tsh.primary_auth_method_id as target_scope_history_primary_auth_method_id,
      -- static
      -- host catalogs
      shch.public_id as static_catalog_history_public_id,
      shch.project_id as static_catalog_history_project_id,
      shch.name as static_catalog_history_name,
      shch.description as static_catalog_history_description,
      -- hosts
      shh.public_id as static_host_history_public_id,
      shh.name as static_host_history_name,
      shh.description as static_host_history_description,
      -- catalog_id is unnecessary as its inferred from the host catalog row
      shh.address as static_host_history_address,

      -- plugin
      -- host catalogs
      hpch.public_id as plugin_catalog_history_public_id,
      hpch.project_id as plugin_catalog_history_project_id,
      hpch.name as plugin_catalog_history_name,
      hpch.description as plugin_catalog_history_description,
      hpch.attributes as plugin_catalog_history_attributes,
      hpch.plugin_id as plugin_catalog_history_plugin_id,
      hpch.worker_filter as plugin_catalog_history_worker_filter,
      -- hosts
      hph.public_id as plugin_host_history_public_id,
      hph.name as plugin_host_history_name,
      hph.description as plugin_host_history_description,
      -- catalog_id is unnecessary as its inferred from the host catalog row
      hph.external_id as plugin_host_history_external_id,
      hph.external_name as plugin_host_history_external_name

    from recording_session rs
    join storage_plugin_storage_bucket sb on
      rs.storage_bucket_id = sb.public_id
    join iam_user_hst uh on
      rs.user_hst_id = uh.history_id
    join iam_scope_hst as ush on
      rs.user_scope_hst_id = ush.history_id
    join (
      select public_id, name, description, default_port, session_max_seconds, session_connection_limit,
             worker_filter, ingress_worker_filter, egress_worker_filter, default_client_port,
             enable_session_recording, storage_bucket_id, history_id, 'ssh' as type
        from target_ssh_hst
       union all
      select public_id, name, description, default_port, session_max_seconds, session_connection_limit,
             worker_filter, ingress_worker_filter, egress_worker_filter, default_client_port,
             enable_session_recording, storage_bucket_id, history_id, 'rdp' as type
        from target_rdp_hst
    ) as th on
      rs.target_hst_id = th.history_id
    join iam_scope_hst as tsh on
      rs.target_project_hst_id = tsh.history_id
    left join static_host_catalog_hst as shch on
      rs.host_catalog_hst_id = shch.history_id
    left join host_plugin_catalog_hst as hpch on
      rs.host_catalog_hst_id = hpch.history_id
    left join static_host_hst as shh on
      rs.host_hst_id = shh.history_id
    left join host_plugin_host_hst as hph on
      rs.host_hst_id = hph.history_id
    where (rs.delete_after is null or rs.delete_after > now())
      and (rs.delete_time is null or rs.delete_time > now());
  comment on view session_recording_aggregate is
    'session_recording_aggregate contains the session recording resource with its storage bucket scope info and historical user info.';

commit;
