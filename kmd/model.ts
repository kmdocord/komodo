export type KmdType =
  | { kind: "primitive"; name: string }
  | { kind: "named"; name: string }
  | { kind: "pointer"; mutable: boolean; inner: KmdType }
  | { kind: "option"; inner: KmdType }
  | { kind: "result"; args: [KmdType, KmdType] };

export type KmdDeclaration =
  | { kind: "opaque"; name: string }
  | {
      kind: "record";
      name: string;
      repr: "c" | "rust";
      fields: Array<{ name: string; type: string; typeAst: KmdType }>;
    }
  | {
      kind: "extern";
      name: string;
      abi: "c" | "rust";
      symbol: string;
      signature: string;
      args: KmdType[];
      resultType: KmdType;
      fingerprint?: string;
      offset?: number;
    };

export interface KmdFieldLayout {
  name: string;
  offset: number;
  size: number;
  align: number;
}

export interface KmdRecordLayout {
  name: string;
  repr: "c" | "rust";
  stable: boolean;
  size: number;
  align: number;
  fields: KmdFieldLayout[];
}
