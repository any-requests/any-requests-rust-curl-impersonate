import { useMemo, useState } from "react";
import { Button, Input, Segmented, Select, Table, Tag, Typography } from "antd";
import { Link } from "react-router-dom";
import { aliases, familyLabel, records } from "../data/library";
import type { FingerprintRecord } from "../data/library";
import { familyOf } from "../data/families";
import { FidelityTag } from "./FidelityTag";
import { fmt, useMessages } from "../i18n";

// The whole built-in library, searchable. The list is generated from the
// crate, so what the site shows is what the library ships.

// Only a family with a page of its own gets a link here. The runtimes page
// owns seventeen families, and repeating "运行时" on every row would say
// nothing; the family select already covers that case.
function specificPage(family: string) {
  const page = familyOf(family);
  return page && page.members.length > 0 && page.key !== "runtimes" && page.members.length <= 6
    ? page
    : undefined;
}

export function LibraryExplorer() {
  const { t } = useMessages();
  const l = t.library.explorer;
  const [query, setQuery] = useState("");
  const [family, setFamily] = useState<string | undefined>();
  const [fidelity, setFidelity] = useState<"all" | "exact" | "other">("all");
  const [platform, setPlatform] = useState<string | undefined>();

  const families = useMemo(
    () =>
      Array.from(new Set(records.map((r) => r.family).filter(Boolean)))
        .map((key) => ({ label: familyLabel(t, key), value: key }))
        .sort((a, b) => a.label.localeCompare(b.label)),
    [t],
  );

  // Platform names are the same in both bundles (Linux, macOS, Android …);
  // the split panel's labels are the shared vocabulary for them.
  const platforms = useMemo(
    () =>
      Array.from(new Set(records.map((r) => r.platform).filter(Boolean)))
        .map((key): { label: string; value: string } => ({
          label: (t.platformSplit.names as Record<string, string>)[key] ?? key,
          value: key,
        }))
        .sort((a, b) => a.label.localeCompare(b.label)),
    [t],
  );

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return records.filter((record) => {
      if (family && record.family !== family) return false;
      if (platform && record.platform !== platform) return false;
      if (fidelity === "exact" && record.fidelity !== "exact") return false;
      if (fidelity === "other" && record.fidelity === "exact") return false;
      if (!needle) return true;
      return (
        record.name.toLowerCase().includes(needle) ||
        record.client.toLowerCase().includes(needle) ||
        record.ja4.toLowerCase().includes(needle)
      );
    });
  }, [query, family, platform, fidelity]);

  const columns = useMemo(
    () => [
      {
        title: l.columns.name,
        dataIndex: "name",
        key: "name",
        render: (value: string, record: FingerprintRecord) => {
          const page = specificPage(record.family);
          return (
            <span className="mono" style={{ fontSize: 12.5 }}>
              {value}
              {page ? (
                <Link
                  to={page.path}
                  className="library__family-link"
                  title={fmt(l.visit, {
                    title: t.data.families[page.key as keyof typeof t.data.families].title,
                  })}
                >
                  {t.data.families[page.key as keyof typeof t.data.families].nav}
                </Link>
              ) : null}
            </span>
          );
        },
        sorter: (a: FingerprintRecord, b: FingerprintRecord) => a.name.localeCompare(b.name),
      },
      {
        title: l.columns.client,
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
        title: l.columns.platform,
        dataIndex: "platform",
        key: "platform",
        width: 110,
        filters: Array.from(new Set(records.map((r) => r.platform).filter(Boolean)))
          .sort()
          .map((key) => ({
            text: (t.platformSplit.names as Record<string, string>)[key] ?? key,
            value: key,
          })),
        onFilter: (value: unknown, record: FingerprintRecord) => record.platform === value,
      },
      {
        title: l.columns.ja4,
        dataIndex: "ja4",
        key: "ja4",
        render: (value: string) =>
          value ? (
            <span className="mono" style={{ fontSize: 12 }}>
              {value}
            </span>
          ) : (
            "—"
          ),
      },
      {
        title: l.columns.fidelity,
        dataIndex: "fidelity",
        key: "fidelity",
        width: 100,
        render: (value: FingerprintRecord["fidelity"]) => <FidelityTag value={value} />,
      },
    ],
    [l, t],
  );

  return (
    <section className="section" id="library">
      <span className="section__kicker">{l.kicker}</span>
      <h2 className="section__title">{fmt(l.title, { n: records.length })}</h2>
      <Typography.Paragraph className="section__lede">
        {fmt(l.lede, { aliases: aliases.length })}
      </Typography.Paragraph>

      <div style={{ display: "flex", gap: 12, marginBottom: 18, flexWrap: "wrap" }}>
        <Input
          allowClear
          placeholder={l.search}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          style={{ maxWidth: 340 }}
        />
        <Select
          allowClear
          placeholder={l.familyFilter}
          options={families}
          value={family}
          onChange={(value) => setFamily(value)}
          style={{ minWidth: 200 }}
        />
        <Select
          allowClear
          placeholder={l.platformFilter}
          options={platforms}
          value={platform}
          onChange={(value) => setPlatform(value)}
          style={{ minWidth: 160 }}
        />
        <Segmented
          value={fidelity}
          onChange={(value) => setFidelity(value as typeof fidelity)}
          options={[
            { label: l.all, value: "all" },
            { label: l.exact, value: "exact" },
            { label: l.other, value: "other" },
          ]}
        />
        <Tag bordered={false} style={{ alignSelf: "center" }}>
          {fmt(l.matched, { n: filtered.length })}
        </Tag>
        {query || family || platform || fidelity !== "all" ? (
          <Button
            type="text"
            size="small"
            onClick={() => {
              setQuery("");
              setFamily(undefined);
              setPlatform(undefined);
              setFidelity("all");
            }}
          >
            {l.clear}
          </Button>
        ) : null}
      </div>

      {filtered.length === 0 ? (
        <p className="library__empty">
          {l.empty}{" "}
          <Link to="/clients">{l.byClients}</Link>
        </p>
      ) : null}

      {filtered.length > 0 ? (
        <Table
          rowKey="name"
          size="small"
          columns={columns}
          dataSource={filtered}
          pagination={{ pageSize: 20, showSizeChanger: false }}
          // Without this the table keeps its own width on a phone and
          // stretches the whole page sideways.
          scroll={{ x: 820 }}
        />
      ) : null}
    </section>
  );
}
