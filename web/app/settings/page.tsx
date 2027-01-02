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
import { readMember, readNewToken, readToken, ROLES, roleName } from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { anything, nothing } from "@/lib/shape";

const ROLE_CHOICES = ROLES.map((r) => [r, roleName(r)] as const);

function Members({ c }: { c: PlatformContext }) {
  const url = `${c.base}/members`;
  const { value, again } = useLoad(url, (signal) => callItems(url, readMember, signal));
  const [id, setId] = useState("");
  const [role, setRole] = useState("viewer");
  const action = useAction(() => {
    setId("");
    again();
  });
  const leave = useAction(() => {
    c.setParams({ project: "" });
    c.reload();
  });
  const owner = c.project.role === "owner" && !isExample;
  const put = (user: string, newRole: string) =>
    void action.run(() =>
      call(`${url}/${encodeURIComponent(user)}`, anything, {
        method: "PUT",
        body: { user_id: user, role: newRole },
      })
    );
  return (
    <section className="card">
      <h2>Members</h2>
      <p className="muted">
        An Administrator can do everything. An approver can decide about fixes and rules. An
        engineer uploads scans and registers fixes. An analyst handles findings and writes rules. An
        auditor and a viewer only look; an auditor also reads the audit log.
      </p>
      <Loaded value={value}>
        {(members) => (
          <ul className="plain-list">
            {members.map((m) => (
              <li key={m.user_id} className="row-between">
                <span className="break">
                  {m.display_name}
                  {m.user_id === c.me.id ? " (you)" : ""}
                </span>
                {owner && m.user_id !== c.me.id && m.role !== "automation" ? (
                  <span className="filters">
                    <Choice
                      label={`Role of ${m.display_name}`}
                      value={m.role}
                      options={ROLE_CHOICES}
                      onChange={(v) => put(m.user_id, v)}
                    />
                    <button
                      type="button"
                      className="btn"
                      disabled={action.busy}
                      onClick={() =>
                        void action.run(() =>
                          call(`${url}/${m.user_id}`, nothing, { method: "DELETE" })
                        )
                      }
                    >
                      Remove
                    </button>
                  </span>
                ) : (
                  <span className="filters">
                    <span>{roleName(m.role)}</span>
                    {m.user_id === c.me.id && !isExample ? (
                      <button
                        type="button"
                        className="btn"
                        disabled={action.busy}
                        onClick={() =>
                          void leave.run(() =>
                            call(`${c.base}/leave`, nothing, { method: "POST" })
                          )
                        }
                      >
                        Leave this project
                      </button>
                    ) : null}
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
      </Loaded>
      {owner ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            put(id.trim(), role);
          }}
        >
          <h3>Add a member</h3>
          <p className="muted">The person finds their user ID on this page, in their own account.</p>
          <div className="filters">
            <label className="choice">
              User ID
              <input required value={id} onChange={(e) => setId(e.target.value)} />
            </label>
            <Choice label="Role" value={role} options={ROLE_CHOICES} onChange={setRole} />
            <button type="submit" className="btn" disabled={action.busy}>
              Add
            </button>
          </div>
        </form>
      ) : null}
      {action.problem}
      {leave.problem}
      <p className="muted break">Your user ID: {c.me.id}</p>
    </section>
  );
}

function Tokens({ c }: { c: PlatformContext }) {
  const { value, again } = useLoad("tokens", (s) => callItems("/v1/tokens", readToken, s));
  const [label, setLabel] = useState("");
  const [days, setDays] = useState("30");
  const [readOnly, setReadOnly] = useState(true);
  const [fresh, setFresh] = useState("");
  const action = useAction(() => {
    setLabel("");
    again();
  });
  return (
    <section className="card">
      <h2>API tokens</h2>
      <Loaded value={value}>
        {(tokens) => (
          <ul className="plain-list">
            {tokens.map((t) => {
              const ended = t.revoked_at !== null || Date.parse(t.expires_at) < c.now;
              return (
                <li key={t.id} className="row-between">
                  <span className="break">
                    {t.label}
                    <span className="muted">
                      {" "}
                      {ended ? "(ended)" : `(until ${formatDate(t.expires_at)})`}
                      {t.read_only ? ", only reads" : ""}
                      {t.project_id ? ", one project" : ", all projects"}
                    </span>
                  </span>
                  {ended ? null : (
                    <button
                      type="button"
                      className="btn"
                      disabled={isExample || action.busy}
                      onClick={() =>
                        void action.run(() =>
                          call(`/v1/tokens/${t.id}`, nothing, { method: "DELETE" })
                        )
                      }
                    >
                      End it
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Loaded>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setFresh("");
          void action.run(async () => {
            const body = {
              label: label.trim(),
              days: Number(days),
              read_only: readOnly,
              project_id: c.project.id,
            };
            setFresh((await call("/v1/tokens", readNewToken, { method: "POST", body })).token);
          });
        }}
      >
        <h3>New token for this project</h3>
        <div className="filters">
          <label className="choice">
            Name
            <input
              required
              maxLength={120}
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
          </label>
          <Choice label="Days" value={days} options={["7", "30", "90"]} onChange={setDays} />
          <label>
            <input
              type="checkbox"
              checked={readOnly}
              onChange={(e) => setReadOnly(e.target.checked)}
            />{" "}
            Only reads
          </label>
          <button type="submit" className="btn" disabled={isExample || action.busy}>
            Make token
          </button>
        </div>
      </form>
      {action.problem}
      {fresh ? (
        <div className="notice no-print" role="status">
          <strong>Copy it now, it is shown only once:</strong>
          <p className="mono break">{fresh}</p>
          <button type="button" className="btn" onClick={() => setFresh("")}>
            I have it
          </button>
        </div>
      ) : null}
    </section>
  );
}

function Settings({ c }: { c: PlatformContext }) {
  return (
    <>
      <section className="card">
        <h2>Project</h2>
        <p className="break">
          {c.project.name}. Your role: {roleName(c.project.role)}.
        </p>
        <p className="mono break">{c.project.id}</p>
        <p className="muted">
          The commands need this ID, for example <code>cloudspartanx upload --project …</code>
        </p>
      </section>
      <Members c={c} />
      <Tokens c={c} />
      <section className="card">
        <h2>What is stored</h2>
        <ul>
          <li>
            Chosen facts about your resources, such as names, IDs, sizes and open ports. No
            passwords, no values of Lambda variables and no text of policies.
          </li>
          <li>The account as a code and its last 4 digits, never the whole number.</li>
          <li>Your user name and a random user ID. No email address.</li>
          <li>Tokens only as a fingerprint, so nobody can read them later.</li>
          <li>Terraform code of a check for about one hour. After that only the result.</li>
        </ul>
      </section>
    </>
  );
}

export default function SettingsPage() {
  return <PlatformPage title="Settings">{(c) => <Settings c={c} />}</PlatformPage>;
}
