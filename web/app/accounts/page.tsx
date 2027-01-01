"use client";

import { Badge, Loaded, PlatformPage, useLoad, type PlatformContext } from "@/components/Platform";
import { callAll, callItems } from "@/lib/api";
import { ageText, latestScans, plain, readScan, scanLabel } from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { readAccount } from "@/lib/web";

function Accounts({ c }: { c: PlatformContext }) {
  const { value } = useLoad(c.base, async (signal) => {
    const [accounts, scans] = await Promise.all([
      callItems(`${c.base}/accounts`, readAccount, signal),
      callAll(`${c.base}/snapshots`, readScan, signal),
    ]);
    return { accounts, scans: latestScans(scans.items) };
  });
  return (
    <Loaded value={value}>
      {({ accounts, scans }) =>
        accounts.length === 0 ? (
          <p className="notice">
            No data yet: there is no scan. Run <code>cloudspartanx upload</code>.
          </p>
        ) : (
          accounts.map((a) => {
            const scan = scans.find(
              (s) => s.account_hash === a.account_hash && s.region === a.region
            );
            return (
              <section className="card" key={`${a.account_hash} ${a.region}`}>
                <h2>
                  Account …{a.account_last4}, {a.region}
                </h2>
                <p>
                  <Badge {...scanLabel(a.state)} /> Last read {formatDate(a.captured_at)},{" "}
                  {ageText(a.captured_at, c.now)}.
                </p>
                <div className="table-wrap">
                  <table className="run-table">
                    <thead>
                      <tr>
                        <th>Read</th>
                        <th>State</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(scan?.coverage ?? {}).map(([read, state]) => (
                        <tr key={read}>
                          <td className="break">{read}</td>
                          <td>{state === "complete" ? "Complete" : `Not checked: ${plain(state)}`}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            );
          })
        )
      }
    </Loaded>
  );
}

export default function AccountsPage() {
  return <PlatformPage title="Connected accounts">{(c) => <Accounts c={c} />}</PlatformPage>;
}
