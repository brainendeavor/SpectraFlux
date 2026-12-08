mod broker;
mod checkpoint;
mod config;
mod crypto;
mod db;
mod kv;
mod mailer;
mod redis;
mod service;

use crate::wasm::host_state::HostState;
use crate::wasm::WasmHost;
use anyhow::{anyhow, Result};
use wasmtime::{Caller, Linker};

impl WasmHost {
    pub(in crate::wasm) fn create_linker(&self) -> Result<Linker<HostState>> {
        let mut linker = Linker::new(&self.engine);
        self.bind_host_env(&mut linker)?;
        self.bind_host_db(&mut linker)?;
        self.bind_host_checkpoint(&mut linker)?;
        self.bind_host_kv(&mut linker)?;
        self.bind_host_redis(&mut linker)?;
        self.bind_host_broker(&mut linker)?;
        self.bind_host_config(&mut linker)?;
        self.bind_host_service(&mut linker)?;
        self.bind_host_crypto(&mut linker)?;
        self.bind_host_mailer(&mut linker)?;
        Ok(linker)
    }

    fn bind_host_env(&self, linker: &mut Linker<HostState>) -> Result<()> {
        linker
            .func_wrap(
                "env",
                "abort",
                |_caller: Caller<'_, HostState>, msg_ptr: u32, file_ptr: u32, line: u32, col: u32| {
                    log::error!(
                        "Guest abort triggered: msg_ptr={}, file_ptr={}, line={}, col={}",
                        msg_ptr,
                        file_ptr,
                        line,
                        col
                    );
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;
        Ok(())
    }

}
