"use client";

import Link from "next/link";
import { useState } from "react";

import { Loaded, PlatformPage, useAction, useLoad, type PlatformContext } from "@/components/Platform";
import { call, callItems, isExample } from "@/lib/api";
import { plain } from "@/lib/platform";
import { nothing } from "@/lib/shape";
import { readAnswer, readTalk, readTalks } from "@/lib/web";

function Source({ c, source }: { c: PlatformContext; source: string }) {
  const [kind, ...rest] = source.split(":");
  const id = rest.join(":");
  const pages: Record<string, string> = {
    finding: c.to("/finding", { id }),
    fix: c.to("/fix", { id }),
    resource: c.to("/resource", { key: id }),
    rule: c.to("/guard"),
    snapshot: c.to("/accounts"),
    project: c.to("/dashboard"),
  };
  const href = kind === "aws" ? c.to("/resource", { key: source }) : pages[kind];
  return href ? <Link href={href}>{plain(kind)}</Link> : <span>{source}</span>;
}

function Talk({ c, id, removed }: { c: PlatformContext; id: string; removed: () => void }) {
  const url = `${c.base}/chat/${id}`;
  const { value, again } = useLoad(url, (signal) => call(url, readTalk, { signal }));
  const action = useAction(removed);
  return (
    <section className="card" aria-label="One talk">
      <Loaded value={value}>
        {({ messages }) => (
          <ul className="plain-list">
            {messages.map((m, n) => (
              <li key={n} className="subcard">
                <p>
                  <strong>You:</strong> {m.question}
                </p>
                <p className="break" style={{ whiteSpace: "pre-wrap" }}>
                  <strong>The program said:</strong> {m.answer}
                </p>
                {"rule_draft" in m.data ? (
                  <p className="notice">
                    A draft of a rule. It is off. Save it on the page{" "}
                    <Link href={c.to("/guard")}>Guard rules</Link>.
                  </p>
                ) : null}
                <p className="muted">
                  Sources:{" "}
                  {m.sources.map((s) => (
                    <span key={s}>
                      <Source c={c} source={s} />{" "}
                    </span>
                  ))}
                </p>
                {m.ai.text ? (
                  <p className="notice notice-warn break">
                    <strong>A model said ({m.ai.label}):</strong> {m.ai.text}
                  </p>
                ) : (
                  <p className="muted">
                    No model text{m.ai.reason ? `: ${m.ai.reason}` : ` (${plain(m.ai.state)})`}.
                  </p>
                )}
              </li>
            ))}
          </ul>
        )}
      </Loaded>
      <div className="button-row no-print">
        <button type="button" className="btn" onClick={again}>
          Read again
        </button>
        {isExample ? null : (
          <button
            type="button"
            className="btn btn-danger"
            onClick={() => void action.run(() => call(url, nothing, { method: "DELETE" }))}
          >
            Delete this talk
          </button>
        )}
      </div>
      {action.problem}
    </section>
  );
}

function Chat({ c }: { c: PlatformContext }) {
  const url = `${c.base}/chat`;
  const { value, again } = useLoad(url, (signal) => callItems(url, readTalks, signal));
  const [question, setQuestion] = useState("");
  const talk = c.param("talk");
  const [asked, setAsked] = useState(0);
  const action = useAction(() => {
    setQuestion("");
    setAsked((n) => n + 1);
    again();
  });
  return (
    <>
      <form
        className="card no-print"
        onSubmit={(e) => {
          e.preventDefault();
          void action.run(async () => {
            const body = talk ? { question, talk_id: talk } : { question };
            const got = await call(url, readAnswer, { method: "POST", body });
            c.setParams({ talk: got.talk_id });
          });
        }}
      >
        <label className="field-label" htmlFor="question">
          Your question
        </label>
        <input
          id="question"
          className="wide-input"
          required
          maxLength={500}
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
        />
        <div className="button-row">
          <button type="submit" className="btn btn-primary" disabled={isExample || action.busy}>
            Ask
          </button>
          {talk ? (
            <button type="button" className="btn" onClick={() => c.setParams({ talk: "" })}>
              New talk
            </button>
          ) : null}
        </div>
      </form>
      {action.problem}
      {talk ? (
        <Talk
          key={`${talk} ${asked}`}
          c={c}
          id={talk}
          removed={() => {
            c.setParams({ talk: "" });
            again();
          }}
        />
      ) : null}
      <section className="card">
        <h2>Earlier talks</h2>
        <Loaded value={value}>
          {(items) =>
            items.length === 0 ? (
              <p>No data yet: ask your first question.</p>
            ) : (
              <ul>
                {items.map((t) => (
                  <li key={t.id} className="break">
                    <Link href={c.to("/chat", { talk: t.id })}>{t.first_question || "A talk"}</Link>
                  </li>
                ))}
              </ul>
            )
          }
        </Loaded>
      </section>
    </>
  );
}

export default function ChatPage() {
  return <PlatformPage title="Chat">{(c) => <Chat c={c} />}</PlatformPage>;
}
