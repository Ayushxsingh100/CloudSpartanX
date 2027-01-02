"use client";

import Link from "next/link";

import {
  Badge,
  Choice,
  ExportButtons,
  Loaded,
  PlatformPage,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { CloudChoice, CloudTag } from "@/components/Cloud";
import { FindingDetail } from "@/components/FindingDetail";
import { callAll } from "@/lib/api";
import {
  CLOUDS,
  cloudOf,
  findingLabel,
  FINDING_STATES,
  isOpen,
  readFinding,
  ruleTitle,
  scoreText,
  SEVERITIES,
  severityTone,
  shortKey,
} from "@/lib/platform";

function Findings({ c }: { c: PlatformContext }) {
  const { value, again } = useLoad(c.base, (s) => callAll(`${c.base}/findings`, readFinding, s));
  const [state, severity] = [c.param("state") || "now", c.param("severity")];
  const [chosen, cloud] = [c.param("finding"), c.param("cloud")];
  return (
    <>
      <div className="filters no-print">
        <CloudChoice c={c} />
        <Choice
          label="State"
          value={state}
          options={[
            ["now", "Open now"],
            ["all", "All"],
            ...FINDING_STATES.map((s) => [s, findingLabel(s).word] as const),
          ]}
          onChange={(v) => c.setParams({ state: v === "now" ? "" : v })}
        />
        <Choice
          label="Severity"
          value={severity}
          options={[["", "All"], ...SEVERITIES]}
          onChange={(v) => c.setParams({ severity: v })}
        />
      </div>
      {chosen ? <FindingDetail key={chosen} c={c} id={chosen} changed={again} /> : null}
      <Loaded value={value}>
        {({ items, more }) => {
          const shown = items.filter(
            (f) =>
              (state === "all" || (state === "now" ? isOpen(f) : f.state === state)) &&
              (!severity || f.severity === severity) &&
              (!cloud || cloudOf(f.resource_key) === cloud)
          );
          return (
            <section className="card">
              <p>
                {shown.length} of {more ? "at least " : ""}
                {items.length} findings.
                {more ? " Only the 1000 with the highest risk are read here." : ""}
              </p>
              {shown.length === 0 ? (
                <p className="notice">
                  Nothing matches. This says nothing about parts that no scan has read.{" "}
                  <Link href={c.to("/dashboard")}>What was read?</Link>
                </p>
              ) : (
                <>
                  <ExportButtons
                    name="findings"
                    rows={[
                      ["Rule", "Severity", "State", "Score", "Resource", "Cause", "First seen", "Cloud"],
                      ...shown.map((f) => [
                        ruleTitle(f.rule),
                        f.severity,
                        findingLabel(f.state).word,
                        scoreText(f),
                        f.resource_key,
                        f.cause,
                        f.first_seen_at,
                        CLOUDS[cloudOf(f.resource_key)],
                      ]),
                    ]}
                  />
                  <div className="table-wrap">
                    <table className="run-table">
                      <thead>
                        <tr>
                          <th>Finding</th>
                          <th>Severity</th>
                          <th>State</th>
                          <th>Score</th>
                        </tr>
                      </thead>
                      <tbody>
                        {shown.map((f) => (
                          <tr key={f.id}>
                            <td>
                              <Link href={c.to("/finding", { id: f.id })}>{ruleTitle(f.rule)}</Link>
                              <div className="muted break">
                                <CloudTag of={cloudOf(f.resource_key)} /> {shortKey(f.resource_key)}
                              </div>
                            </td>
                            <td>
                              <Badge word={f.severity} tone={severityTone(f.severity)} />
                            </td>
                            <td>
                              <Badge {...findingLabel(f.state)} />
                            </td>
                            <td>{scoreText(f)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </section>
          );
        }}
      </Loaded>
    </>
  );
}

export default function FindingsPage() {
  return <PlatformPage title="Findings">{(c) => <Findings c={c} />}</PlatformPage>;
}
