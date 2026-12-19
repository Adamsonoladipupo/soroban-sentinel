use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum StateArchivalEventKind {
    TtlExtension,
    Archived,
    Restored,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ContractEvent {
    pub id: String,
    pub contract_id: String,
    pub ledger: u32,
    pub kind: StateArchivalEventKind,
    pub topics: Vec<String>,
    pub value_xdr: String,
    pub live_until_ledger: Option<u32>,
}
