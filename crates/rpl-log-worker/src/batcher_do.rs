// The Durable Object classes follow the shape of Azul's `ct_worker` (Copyright (c) 2025
// Cloudflare, Inc.; BSD-3-Clause, https://opensource.org/licenses/BSD-3-Clause).

//! The Batcher Durable Objects: Azul's `GenericBatcher`, used when `num_batchers > 0`.

use generic_log_worker::{BatcherConfig, GenericBatcher, get_sharded_durable_object_base_name};
#[allow(clippy::wildcard_imports)]
use worker::*;

use crate::{CONFIG, RplSequenceMetadata};

#[durable_object(fetch)]
struct Batcher(GenericBatcher<RplSequenceMetadata>);

impl DurableObject for Batcher {
    fn new(state: State, env: Env) -> Self {
        let name = get_sharded_durable_object_base_name(&state);
        let config = BatcherConfig {
            name,
            max_batch_entries: CONFIG.max_batch_entries,
            batch_timeout_millis: CONFIG.batch_timeout_millis,
            enable_dedup: true,
            location_hint: CONFIG.location_hint.clone(),
        };
        Batcher(GenericBatcher::new(state, env, config))
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        self.0.fetch(req).await
    }
}
