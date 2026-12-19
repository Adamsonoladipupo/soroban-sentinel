use crate::{domain::events::ContractEvent, error::SentinelResult};

#[async_trait::async_trait]
pub trait EventStreamReader: Send + Sync {
    async fn get_contract_events(
        &self,
        contract_id: &str,
        start_ledger: u32,
    ) -> SentinelResult<Vec<ContractEvent>>;
}
