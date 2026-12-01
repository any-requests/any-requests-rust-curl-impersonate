import type { Messages } from "../i18n";

// What each extension id in a captured ClientHello is for. The ids are the
// ones that actually appear in the library's records, and the names come from
// goal-evidence/extension-registry.md, which the crate's tooling generates from
// the captures and the vendored BoringSSL.

export interface ExtensionInfo {
  /** Stable name, as tls.peet.ws and the registry write it. */
  name: string;
  /** One sentence: what the server learns from it, from the bundle. */
  what: string;
}

const NAMES: Record<string, string> = {
  "0": "server_name",
  "5": "status_request",
  "10": "supported_groups",
  "11": "ec_point_formats",
  "13": "signature_algorithms",
  "16": "alpn",
  "18": "signed_certificate_timestamp",
  "23": "extended_master_secret",
  "27": "compress_certificate",
  "28": "record_size_limit",
  "34": "delegated_credentials",
  "35": "session_ticket",
  "41": "pre_shared_key",
  "43": "supported_versions",
  "45": "psk_key_exchange_modes",
  "51": "key_share",
  "4832": "server_padding_request",
  "13172": "next_proto_neg",
  "17513": "application_settings_old",
  "17613": "application_settings",
  "30032": "channel_id",
  "51764": "trust_anchors",
  "65037": "encrypted_client_hello",
  "65281": "renegotiation_info",
};

/** A captured extension order rendered for display: id plus its name. */
export function extensionLabel(t: Messages, id: string): ExtensionInfo {
  const name = NAMES[id];
  if (!name) return { name: `extension ${id}`, what: t.data.extensionsOther };
  const notes = t.data.extensions as Record<string, string | undefined>;
  return { name, what: notes[id] ?? t.data.extensionsOther };
}
