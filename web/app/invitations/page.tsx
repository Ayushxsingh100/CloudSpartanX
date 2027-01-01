"use client";

import Link from "next/link";
import { useState } from "react";

import {
  Choice,
  Loaded,
  PlatformPage,
  useAction,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { ApiError, call, callItems, isExample } from "@/lib/api";
import { roleName, ROLES } from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { nothing } from "@/lib/shape";
import { readAccepted, readInvitation, readNewInvitation } from "@/lib/web";

const DEAD_CODE =
  "This code does not work. It was used, taken back or is older than 7 days. " +
  "Ask an Administrator of the project for a new one.";

function Use() {
  const [code, setCode] = useState("");
  const [joined, setJoined] = useState<{ project_id: string; role: string } | null>(null);
  const action = useAction(() => setCode(""));
  return (
    <section className="card">
      <h2>Use an invitation</h2>
      <form
        className="filters"
        onSubmit={(e) => {
          e.preventDefault();
          setJoined(null);
          void action.run(async () => {
            const body = { code: code.trim() };
            try {
              setJoined(
                await call("/v1/invitations/accept", readAccepted, { method: "POST", body })
              );
            } catch (error) {
              if (error instanceof ApiError && error.kind === "no_access") {
                throw new Error(DEAD_CODE);
              }
              throw error;
            }
          });
        }}
      >
        <label className="choice">
          Invitation code
          <input required autoComplete="off" value={code} onChange={(e) => setCode(e.target.value)} />
        </label>
        <button type="submit" className="btn" disabled={action.busy}>
          Use this code
        </button>
      </form>
      {action.problem}
      {joined ? (
        <p className="notice" role="status">
          You are now in the project. Your role: {roleName(joined.role)}.{" "}
          <Link href={`/dashboard?project=${joined.project_id}`}>Open the project</Link>
        </p>
      ) : null}
    </section>
  );
}

function Made({ c }: { c: PlatformContext }) {
  const url = `${c.base}/invitations`;
  const { value, again } = useLoad(url, (signal) => callItems(url, readInvitation, signal));
  const [role, setRole] = useState("viewer");
  const [fresh, setFresh] = useState("");
  const action = useAction(again);
  const stateOf = (i: ReturnType<typeof readInvitation>) =>
    i.used
      ? "used"
      : i.revoked
        ? "taken back"
        : Date.parse(i.expires_at) <= Date.now()
          ? "ended"
          : "waiting";
  return (
    <section className="card">
      <h2>Invite a person</h2>
      <p className="muted">
        A code works once, for 7 days. Give it to one person over a safe way. It is shown only once.
      </p>
      <form
        className="filters"
        onSubmit={(e) => {
          e.preventDefault();
          setFresh("");
          void action.run(async () => {
            const made = await call(url, readNewInvitation, { method: "POST", body: { role } });
            setFresh(made.code);
          });
        }}
      >
        <Choice
          label="Role of the new member"
          value={role}
          options={ROLES.map((r) => [r, roleName(r)] as const)}
          onChange={setRole}
        />
        <button type="submit" className="btn" disabled={action.busy}>
          Make invitation
        </button>
      </form>
      {fresh ? (
        <div className="notice no-print" role="status">
          <strong>Copy it now, it is shown only once:</strong>
          <p className="mono break">{fresh}</p>
          <button type="button" className="btn" onClick={() => setFresh("")}>
            I have it
          </button>
        </div>
      ) : null}
      {action.problem}
      <Loaded value={value}>
        {(items) =>
          items.length === 0 ? (
            <p>There is no invitation yet.</p>
          ) : (
            <ul className="plain-list">
              {items.map((i) => (
                <li key={i.id} className="row-between">
                  <span>
                    {roleName(i.role)}: {stateOf(i)}
                    {stateOf(i) === "waiting" ? `, until ${formatDate(i.expires_at)}` : ""}
                  </span>
                  {stateOf(i) === "waiting" ? (
                    <button
                      type="button"
                      className="btn"
                      disabled={action.busy}
                      onClick={() =>
                        void action.run(() =>
                          call(`${url}/${i.id}`, nothing, { method: "DELETE" })
                        )
                      }
                    >
                      Take it back
                    </button>
                  ) : null}
                </li>
              ))}
            </ul>
          )
        }
      </Loaded>
    </section>
  );
}

export default function InvitationsPage() {
  const example = <p className="notice">The example has no data for this page.</p>;
  return (
    <PlatformPage title="Invitations" account={() => <Use />}>
      {(c) =>
        isExample ? (
          example
        ) : (
          <>
            {c.project.role === "owner" ? (
              <Made key={c.project.id} c={c} />
            ) : (
              <p className="notice">Only an Administrator of the project invites people to it.</p>
            )}
            <Use />
          </>
        )
      }
    </PlatformPage>
  );
}
