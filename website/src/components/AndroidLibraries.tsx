import { useMemo } from "react";
import { Card, Col, Row, Table, Tag, Typography } from "antd";
import { androidFidelity, androidGroups, androidRecordCount } from "../data/library";
import type { FingerprintRecord } from "../data/library";
import { FidelityTag } from "./FidelityTag";
import { stackIcon } from "./icons";
import { fmt, useMessages } from "../i18n";

// The Android section: every built-in Android record, grouped by the library
// that shapes the ClientHello. Each group states what the library is, then
// lists the versions with the JA4 taken from the record's own capture.

export function AndroidLibraries() {
  const { t } = useMessages();
  const a = t.androidLibs;
  const groups = t.data.androidGroups as Record<string, { title: string; blurb: string }>;

  const columns = useMemo(
    () => [
      {
        title: a.columns.records,
        dataIndex: "name",
        key: "name",
        render: (value: string) => <span className="mono">{value}</span>,
      },
      {
        title: a.columns.version,
        dataIndex: "version",
        key: "version",
        width: 150,
        render: (value: string) => value || "—",
      },
      {
        title: a.columns.ja4,
        dataIndex: "ja4",
        key: "ja4",
        // The hash is written on two lines so the whole table fits the card
        // without a horizontal scrollbar hiding the fidelity tag.
        render: (value: string) =>
          value ? (
            <span className="mono" style={{ fontSize: 12, lineHeight: 1.5 }}>
              {value.split("_")[0]}
              <br />
              {value.split("_").slice(1).join("_")}
            </span>
          ) : (
            "—"
          ),
      },
      {
        title: a.columns.fidelity,
        dataIndex: "fidelity",
        key: "fidelity",
        width: 100,
        render: (value: FingerprintRecord["fidelity"]) => <FidelityTag value={value} />,
      },
    ],
    [a],
  );

  return (
    <section className="section" id="android">
      <div className="section__head">
        <span className="section__kicker">{a.kicker}</span>
        <h2 className="section__title">{a.title}</h2>
        <Typography.Paragraph>
          {fmt(a.lede, { records: androidRecordCount })}
        </Typography.Paragraph>
        <div className="chip-row">
          <span className="chip">{fmt(a.chips.exact, { n: androidFidelity.exact })}</span>
          <span className="chip">{fmt(a.chips.close, { n: androidFidelity.close })}</span>
          <span className="chip">{fmt(a.chips.versions, { n: 7 })}</span>
          <span className="chip">{fmt(a.chips.stacks, { n: androidGroups.length })}</span>
        </div>
      </div>

      <Row gutter={[20, 20]}>
        {androidGroups.map((group) => (
          <Col xs={24} xl={12} key={group.key}>
            <Card
              className="android-card"
              title={
                <span className="android-card__title">
                  <span className="android-card__icon">{stackIcon(group.key)}</span>
                  {groups[group.key]?.title ?? group.key}
                  <Tag bordered={false} className="count-tag">
                    {group.records.length}
                  </Tag>
                </span>
              }
              bordered
            >
              <Typography.Paragraph
                type="secondary"
                style={{ fontSize: 13, lineHeight: 1.7, marginBottom: 12 }}
              >
                {groups[group.key]?.blurb ?? ""}
              </Typography.Paragraph>
              <Table
                size="small"
                rowKey="name"
                pagination={false}
                columns={columns}
                dataSource={group.records}
                scroll={{ x: 560 }}
              />
            </Card>
          </Col>
        ))}
      </Row>
    </section>
  );
}
