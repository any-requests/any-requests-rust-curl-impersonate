import { useMemo, useState } from "react";
import { Input, Table, Typography } from "antd";
import type { FamilyPage as FamilySpec } from "../data/families";
import { aliasesOf, recordsOf } from "../data/families";
import { traitsFor } from "../data/traits";
import type { FingerprintRecord } from "../data/library";
import { handshakeFor } from "../data/handshakes";
import { FidelityTag } from "../components/FidelityTag";
import { HandshakeAnatomy } from "../components/HandshakeAnatomy";
import { VersionDiff } from "../components/VersionDiff";
import { SharedFingerprints } from "../components/SharedFingerprints";
import { FeatureCoverage } from "../components/FeatureCoverage";
import { familyIcon } from "../components/icons";
import { CodeBlock, Comment, Str } from "../components/CodeBlock";
import { fillLink, fmt, useMessages } from "../i18n";

// One page per client family: what makes that family's hello its own, which
// records belong to it, and how far apart the versions inside it are.

/**
 * Ranks a record by version in a way that survives the library's mixed
 * naming. The record name is the reliable source — `python3.12_requests`
 * carries 3.12 while its `version` field is the requests release, 2.32.5 —
 * so the first number in the name (with an optional minor) wins, and the
 * `version` field is only a fallback.
 */
function versionRank(record: { name: string; version: string }): number {
  const fromName = record.name.match(/(\d+)(?:\.(\d+))?/);
  const fromVersion = record.version.match(/(\d+)(?:\.(\d+))?/);
  const pick = fromName ?? fromVersion;
  if (!pick) return -1;
  return Number(pick[1]) * 1000 + Number(pick[2] ?? 0);
}

export function FamilyPage({ spec }: { spec: FamilySpec }) {
  const { t } = useMessages();
  const f = t.family;
  const familyText = t.data.families[spec.key as keyof typeof t.data.families];
  const labelOf = (family: string): string => {
    const labels = t.data.familyLabels as Record<string, string | undefined>;
    return labels[family] ?? family;
  };
  const all = useMemo(() => recordsOf(spec), [spec]);
  const [query, setQuery] = useState("");

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return all;
    return all.filter(
      (record) =>
        record.name.toLowerCase().includes(needle) ||
        record.client.toLowerCase().includes(needle) ||
        record.ja4.toLowerCase().includes(needle),
    );
  }, [all, query]);

  const traits = useMemo(() => traitsFor(t, spec.members), [t, spec]);

  // Records the anatomy panel can switch between: the ones that captured a
  // real TLS layer, newest versions first, capped so the switch stays readable.
  const anatomyPicks = useMemo(() => {
    const withHandshake = all.filter((record) => handshakeFor(record.name));
    const latest = (list: typeof withHandshake) =>
      list
        .slice()
        .sort((a, b) => versionRank(b) - versionRank(a));
    const picks = [
      ...latest(withHandshake.filter((record) => record.fidelity === "exact")),
      ...latest(withHandshake.filter((record) => record.fidelity !== "exact")),
    ];
    // One toggle per family: Runtimes holds ten Python versions that all send
    // OpenSSL's ClientHello, and ten switches for them would hide the fact
    // that Go, Node and Python differ at all. Chrome, Edge and Brave get one
    // toggle each because they are the same BoringSSL build with different
    // extension sets.
    const byFamily = new Map<string, { record: FingerprintRecord; count: number }>();
    for (const record of picks) {
      const entry = byFamily.get(record.family);
      if (entry) entry.count += 1;
      else byFamily.set(record.family, { record, count: 1 });
    }
    // The family with the most records leads, which puts Chrome first on the
    // Chrome page and Python first on the runtimes page.
    return Array.from(byFamily.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 8)
      .map(({ record }) => ({
        key: record.name,
        label:
          labelOf(record.family) + (record.version ? ` ${record.version.split(".")[0]}` : ""),
      }));
  }, [all, t]);
  const aliasList = aliasesOf(spec);

  // A handful of records spread across the family for the version comparison:
  // the oldest and newest of each family on the page, capped so the two
  // selects stay usable.
  const diffNames = useMemo(() => {
    const byFamily = new Map<string, FingerprintRecord[]>();
    for (const record of all) {
      if (!handshakeFor(record.name)) continue;
      const list = byFamily.get(record.family) ?? [];
      list.push(record);
      byFamily.set(record.family, list);
    }
    // Every record of a family that owns this page (Chrome, Firefox, …) is
    // listed, newest first, so the two selects pair two nearby versions; the
    // shared families get their oldest and newest only, which keeps the
    // runtimes page from listing two hundred Python releases.
    const names: string[] = [];
    for (const [family, list] of byFamily) {
      const ranked = list.slice().sort((x, y) => versionRank(y) - versionRank(x));
      const owned = spec.members.includes(family);
      const wanted = owned ? ranked : [ranked[0], ranked[ranked.length - 1]];
      for (const record of wanted) {
        if (record && !names.includes(record.name)) names.push(record.name);
      }
    }
    return names.slice(0, 40);
  }, [all, t]);
  const exact = all.filter((record) => record.fidelity === "exact").length;

  const columns = [
    {
      title: f.table.records,
      dataIndex: "name",
      key: "name",
      render: (value: string) => (
        <span className="mono" style={{ fontSize: 12.5 }}>
          {value}
        </span>
      ),
      sorter: (a: FingerprintRecord, b: FingerprintRecord) =>
        a.name.localeCompare(b.name),
    },
    {
      title: f.table.client,
      dataIndex: "client",
      key: "client",
      render: (value: string, record: FingerprintRecord) => (
        <>
          <div>{value}</div>
          {record.version ? (
            <div className="note" style={{ fontSize: 12 }}>
              {record.version}
            </div>
          ) : null}
        </>
      ),
    },
    {
      title: f.table.ja4,
      dataIndex: "ja4",
      key: "ja4",
      render: (value: string) =>
        value ? (
          <span className="mono" style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>
            {value}
          </span>
        ) : (
          "—"
        ),
    },
    {
      title: f.table.fidelity,
      dataIndex: "fidelity",
      key: "fidelity",
      width: 92,
      render: (value: FingerprintRecord["fidelity"]) => <FidelityTag value={value} />,
    },
  ];

  return (
    <>
      <section className="hero hero--compact">
        <div className="family-hero">
          <span className="family-hero__icon">{familyIcon(spec.members[0])}</span>
          <div className="hero__eyebrow">{familyText.nav}</div>
        </div>
        <h1 className="hero__title">{familyText.title}</h1>
        <p className="hero__lede">{familyText.lede}</p>
        <div className="chip-row">
          <span className="chip">{fmt(f.records, { n: all.length })}</span>
          <span className="chip">{fmt(f.exact, { n: exact })}</span>
          {spec.members.length > 1 ? (
            <span className="chip">{fmt(f.families, { n: spec.members.length })}</span>
          ) : null}
        </div>
      </section>

      <section className="section">
        <span className="section__kicker">{f.traits.kicker}</span>
        <h2 className="section__title">{f.traits.title}</h2>
        <div className="issue-grid">
          {traits.map((trait) => (
            <div className="issue-card" key={trait.title}>
              <div className="issue-card__title">{trait.title}</div>
              <div className="issue-card__body">{trait.body}</div>
            </div>
          ))}
        </div>
      </section>

      {anatomyPicks.length > 0 ? (
        <HandshakeAnatomy
          picks={anatomyPicks}
          kicker={f.anatomy.kicker}
          title={f.anatomy.title}
          lede={f.anatomy.lede}
        />
      ) : null}

      <section className="section">
        <div className="section__head">
          <span className="section__kicker">{f.all.kicker}</span>
          <h2 className="section__title">{fmt(f.all.title, { n: all.length })}</h2>
          <Typography.Paragraph className="section__lede">
            {fmt(f.all.lede, {
              alias: aliasList.length > 0 ? fmt(f.all.aliasNote, { n: aliasList.length }) : "",
            })}
          </Typography.Paragraph>
          <Input
            allowClear
            placeholder={f.all.search}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            style={{ maxWidth: 340 }}
          />
        </div>
        <Table
          rowKey="name"
          size="small"
          columns={columns}
          dataSource={filtered}
          pagination={{ pageSize: 20, showSizeChanger: false }}
          // Without this the table keeps its own width on a phone and
          // stretches the whole page sideways.
          scroll={{ x: 560 }}
        />
      </section>

      <VersionDiff names={diffNames} />

      <SharedFingerprints names={diffNames} familyLabel={familyText.nav} />

      <FeatureCoverage members={spec.members} />

      <section className="section">
        <span className="section__kicker">{f.pick.kicker}</span>
        <h2 className="section__title">{f.pick.title}</h2>
        <CodeBlock>
          <Comment>{f.pick.comment}</Comment>
          {all.slice(0, 2).map((record) => (
            <span key={record.name}>
              {"let client = Client::new(Profile::find("}
              <Str>{`"${record.name}"`}</Str>
              {").unwrap())?;"}
              <Comment>{f.pick.exists}</Comment>
              {"\n"}
            </span>
          ))}
          {aliasList.slice(0, 1).map((alias) => (
            <span key={alias.name}>
              <Comment>{f.pick.aliasComment}</Comment>
              {"let client = Client::new(Profile::find("}
              <Str>{`"${alias.name}"`}</Str>
              {").unwrap())?;"}
              <Comment>{f.pick.exists}</Comment>
              {"\n"}
            </span>
          ))}
        </CodeBlock>
        {traits.length > 0 ? (
          <p className="note" style={{ marginTop: 16 }}>
            {fillLink(f.pick.libraryNote, f.pick.libraryLink, "/library")}
          </p>
        ) : null}
      </section>
    </>
  );
}
