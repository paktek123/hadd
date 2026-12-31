-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- The approver of an AI analyzer review can say that the command runs even
  -- if the analyzer rates it block when it is run again (#1253). Off unless
  -- chosen, and only for the reviews of analyzer rules.
  alter table guardrail_review
    add column run_even_if_blocked boolean not null default false,
    add constraint run_even_if_blocked_needs_an_approved_analyzer_review
      check(
        not run_even_if_blocked or
        (rule_id like 'analyzer:%' and state in ('approved', 'consumed', 'expired') and approver_id is not null)
      );

  -- It is chosen by the approval and never changes after it.
  create function guardrail_review_fix_run_even_if_blocked() returns trigger
  as $$
  begin
    if tg_op = 'INSERT' then
      if new.run_even_if_blocked then
        raise exception 'a guardrail review starts pending' using errcode = '23601';
      end if;
      return new;
    end if;
    if new.run_even_if_blocked is distinct from old.run_even_if_blocked
       and not (old.state = 'pending' and new.state = 'approved') then
      raise exception 'run_even_if_blocked is set by the approval only' using errcode = '23601';
    end if;
    return new;
  end;
  $$ language plpgsql;
  comment on function guardrail_review_fix_run_even_if_blocked is
    'guardrail_review_fix_run_even_if_blocked lets run_even_if_blocked change '
    'only when a review is approved.';

  create trigger guardrail_review_fix_run_even_if_blocked before insert or update on guardrail_review
    for each row execute function guardrail_review_fix_run_even_if_blocked();
commit;
