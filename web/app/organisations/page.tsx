"use client";

import { useState } from "react";

import {
  Choice,
  Loaded,
  PlatformPage,
  useAction,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { call, callItems, isExample } from "@/lib/api";
import { roleName, ROLES, type Me } from "@/lib/platform";
import { anything, nothing } from "@/lib/shape";
import { readOrganisation, readPerson, readProjectTeam, readTeam } from "@/lib/web";

type Organisation = ReturnType<typeof readOrganisation>;
type Team = ReturnType<typeof readTeam>;
type Person = ReturnType<typeof readPerson>;

const send = (path: string, method: string, body?: unknown) =>
  call(path, method === "DELETE" || path.endsWith("/leave") ? nothing : anything, { method, body });

/** One line to type and one button. */
function One({
  label,
  button,
  start = "",
  busy,
  done,
}: {
  label: string;
  button: string;
  start?: string;
  busy: boolean;
  done: (value: string) => Promise<void>;
}) {
  const [value, setValue] = useState(start);
  return (
    <form
      className="filters"
      onSubmit={(e) => {
        e.preventDefault();
        void done(value.trim()).then(() => setValue(start));
      }}
    >
      <label className="choice">
        {label}
        <input required maxLength={120} value={value} onChange={(e) => setValue(e.target.value)} />
      </label>
      <button type="submit" className="btn" disabled={busy}>
        {button}
      </button>
    </form>
  );
}

function OneTeam({
  url,
  team,
  names,
  admin,
  project,
  role,
  busy,
  run,
}: {
  url: string;
  team: Team;
  names: Map<string, string>;
  admin: boolean;
  project?: PlatformContext["project"];
  role: string;
  busy: boolean;
  run: (work: () => Promise<unknown>) => Promise<void>;
}) {
  const own = `${url}/teams/${team.id}`;
  return (
    <div role="group" aria-label={`Team ${team.name}`} className="card">
      <h3 className="break">Team {team.name}</h3>
      <ul className="plain-list">
        {team.members.map((id) => (
          <li key={id} className="row-between">
            <span className="break">{names.get(id) ?? id}</span>
            {admin ? (
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={() => void run(() => send(`${own}/members/${id}`, "DELETE"))}
              >
                Remove from team
              </button>
            ) : null}
          </li>
        ))}
      </ul>
      {team.members.length === 0 ? <p className="muted">Nobody is in this team.</p> : null}
      {admin ? (
        <>
          <One
            label="User ID to add"
            button="Add to team"
            busy={busy}
            done={(id) => run(() => send(`${own}/members/${encodeURIComponent(id)}`, "PUT"))}
          />
          <One
            key={team.name}
            label="Name of the team"
            button="Rename team"
            start={team.name}
            busy={busy}
            done={(name) => run(() => send(own, "PATCH", { name }))}
          />
          <button
            type="button"
            className="btn btn-danger"
            disabled={busy}
            onClick={() => void run(() => send(own, "DELETE"))}
          >
            Delete team
          </button>
        </>
      ) : null}
      {project && project.role === "owner" ? (
        <Choice
          label={`Role of the team in ${project.name}`}
          value={role}
          options={[["", "no role"], ...ROLES.map((r) => [r, roleName(r)] as const)]}
          onChange={(value) =>
            void run(() => {
              const path = `/v1/projects/${project.id}/teams/${team.id}`;
              return value ? send(path, "PUT", { role: value }) : send(path, "DELETE");
            })
          }
        />
      ) : null}
    </div>
  );
}

function OnePerson({
  url,
  person,
  mine,
  busy,
  run,
}: {
  url: string;
  person: Person;
  mine: boolean;
  busy: boolean;
  run: (work: () => Promise<unknown>) => Promise<void>;
}) {
  const id = person.user_id;
  const press = (label: string, path: string, method: string, body?: unknown) => (
    <button
      type="button"
      className="btn"
      disabled={busy}
      onClick={() => void run(() => send(path, method, body))}
    >
      {label}
    </button>
  );
  return (
    <li aria-label={person.display_name} className="row-between">
      <span className="break">
        {person.display_name}
        {mine ? " (you)" : ""}: {person.administrator ? "Administrator" : "Member"}
        {person.off ? ", switched off" : ""}
      </span>
      <span className="filters">
        {person.administrator
          ? press("Make member", `${url}/administrators/${id}`, "DELETE")
          : press("Make administrator", `${url}/administrators/${id}`, "PUT")}
        {press("Remove from organisation", `${url}/people/${id}`, "DELETE")}
        {mine
          ? null
          : person.off
            ? press("Switch on", `${url}/blocked/${id}`, "DELETE")
            : press("Switch off", `${url}/blocked`, "POST", { user_id: id })}
      </span>
    </li>
  );
}

function OneOrganisation({
  me,
  organisation,
  project,
  changed,
}: {
  me: Me;
  organisation: Organisation;
  project?: PlatformContext["project"];
  changed: () => void;
}) {
  const url = `/v1/organisations/${organisation.id}`;
  const admin = organisation.owner;
  const { value, again } = useLoad(url, async (signal) => {
    const teams = await callItems(`${url}/teams`, readTeam, signal);
    const people = admin ? await callItems(`${url}/people`, readPerson, signal) : [];
    // A project of another organisation answers with an empty list or not at all.
    const roles = project
      ? await callItems(`/v1/projects/${project.id}/teams`, readProjectTeam, signal)
      : [];
    return { teams, people, roles };
  });
  const action = useAction(() => {
    again();
    changed();
  });
  // Who left sees it no more: only the list is read again, never this organisation.
  const leaving = useAction(changed);
  const names = new Map(
    value.state === "ready" ? value.data.people.map((p) => [p.user_id, p.display_name]) : []
  );
  names.set(me.id, me.display_name);
  return (
    <section className="card" aria-label={organisation.name}>
      <h2 className="break">{organisation.name}</h2>
      <p className="muted">
        {admin ? "You are an administrator of it." : "An administrator manages it."}
      </p>
      {action.problem}
      {leaving.problem}
      <Loaded value={value}>
        {({ teams, people, roles }) => (
          <>
            {admin ? (
              <>
                <h3>People</h3>
                <ul className="plain-list">
                  {people.map((p) => (
                    <OnePerson
                      key={p.user_id}
                      url={url}
                      person={p}
                      mine={p.user_id === me.id}
                      busy={action.busy}
                      run={action.run}
                    />
                  ))}
                </ul>
                <One
                  label="User ID of a new administrator"
                  button="Add administrator"
                  busy={action.busy}
                  done={(id) =>
                    action.run(() =>
                      send(`${url}/administrators/${encodeURIComponent(id)}`, "PUT")
                    )
                  }
                />
              </>
            ) : null}
            <h3>Teams</h3>
            {teams.length === 0 ? <p>There is no team yet.</p> : null}
            {teams.map((team) => (
              <OneTeam
                key={team.id}
                url={url}
                team={team}
                names={names}
                admin={admin}
                // Only teams of the organisation of this project can have a role in it.
                project={
                  project && project.organisation_id === organisation.id ? project : undefined
                }
                role={roles.find((r) => r.id === team.id)?.role ?? ""}
                busy={action.busy}
                run={action.run}
              />
            ))}
            {admin ? (
              <>
                <One
                  label="New team name"
                  button="Make team"
                  busy={action.busy}
                  done={(name) => action.run(() => send(`${url}/teams`, "POST", { name }))}
                />
                <One
                  key={organisation.name}
                  label="Name of the organisation"
                  button="Rename organisation"
                  start={organisation.name}
                  busy={action.busy}
                  done={(name) => action.run(() => send(url, "PATCH", { name }))}
                />
              </>
            ) : null}
            <div className="button-row">
              <button
                type="button"
                className="btn"
                disabled={leaving.busy}
                onClick={() => void leaving.run(() => send(`${url}/leave`, "POST"))}
              >
                Leave organisation
              </button>
            </div>
          </>
        )}
      </Loaded>
    </section>
  );
}

function Organisations({ me, project }: { me: Me; project?: PlatformContext["project"] }) {
  const { value, again } = useLoad("organisations", async (signal) =>
    isExample ? [] : callItems("/v1/organisations", readOrganisation, signal)
  );
  const action = useAction(again);
  if (isExample) return <p className="notice">The example has no data for this page.</p>;
  return (
    <>
      <Loaded value={value}>
        {(items) =>
          items.length === 0 ? (
            <p className="notice">You are in no organisation yet. Make one below.</p>
          ) : (
            items.map((o) => (
              <OneOrganisation
                key={o.id}
                me={me}
                organisation={o}
                project={project}
                changed={again}
              />
            ))
          )
        }
      </Loaded>
      <section className="card">
        <h2>Make an organisation</h2>
        <One
          label="New organisation name"
          button="Make organisation"
          busy={action.busy}
          done={(name) => action.run(() => send("/v1/organisations", "POST", { name }))}
        />
        {action.problem}
        <p className="muted break">Your user ID: {me.id}</p>
      </section>
    </>
  );
}

export default function OrganisationsPage() {
  return (
    <PlatformPage title="Organisations" account={(me) => <Organisations me={me} />}>
      {(c) => <Organisations me={c.me} project={c.project} />}
    </PlatformPage>
  );
}
