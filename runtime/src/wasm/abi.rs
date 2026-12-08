use anyhow::{anyhow, Result};
use wasmtime::Caller;

pub(in crate::wasm) fn read_string_from_caller<T>(caller: &mut Caller<'_, T>, ptr: u32, len: u32) -> Result<String> {
    const MAX_HOST_STRING_BYTES: usize = 16 * 1024 * 1024; // 16 MB hard cap per host call
    if (len as usize) > MAX_HOST_STRING_BYTES {
        return Err(anyhow!(
            "Host call string length {} exceeds maximum allowed {} bytes",
            len,
            MAX_HOST_STRING_BYTES
        ));
    }

    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| anyhow!("Fluxcell does not export 'memory'"))?;

    let mem_size = memory.data_size(&*caller);
    let end = (ptr as usize).saturating_add(len as usize);
    if end > mem_size {
        return Err(anyhow!("Memory access out of bounds: {} > {}", end, mem_size));
    }

    let mut buf = vec![0u8; len as usize];
    memory
        .read(&*caller, ptr as usize, &mut buf)
        .map_err(|e| anyhow!("{:#}", e))?;
    String::from_utf8(buf).map_err(|e| anyhow!("Invalid UTF-8 from guest memory: {}", e))
}

pub(in crate::wasm) async fn write_string_to_caller_async<T: Send>(
    caller: &mut Caller<'_, T>,
    s: &str,
) -> Result<u64> {
    let bytes = s.as_bytes();
    let len = bytes.len() as u32;

    let alloc_fn = caller
        .get_export("allocate")
        .and_then(|e| e.into_func())
        .ok_or_else(|| anyhow!("Fluxcell does not export 'allocate'"))?
        .typed::<u32, u32>(&*caller)
        .map_err(|e| anyhow!("{:#}", e))?;

    let ptr = alloc_fn
        .call_async(&mut *caller, len)
        .await
        .map_err(|e| anyhow!("{:#}", e))?;

    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| anyhow!("Fluxcell does not export 'memory'"))?;

    memory
        .write(&mut *caller, ptr as usize, bytes)
        .map_err(|e| anyhow!("{:#}", e))?;
    Ok(((ptr as u64) << 32) | (len as u64))
}

fn fallback_runtime() -> &'static tokio::runtime::Runtime {
    static FALLBACK_RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    FALLBACK_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("Failed to initialize fallback Tokio runtime")
    })
}

pub(in crate::wasm) fn run_async<F: std::future::Future<Output = R> + Send, R: Send>(fut: F) -> R {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            tokio::task::block_in_place(|| handle.block_on(fut))
        } else {
            // Execute on shared multi-thread fallback runtime instead of spawning a new OS thread + runtime per call
            std::thread::scope(|s| {
                s.spawn(|| fallback_runtime().block_on(fut))
                    .join()
                    .unwrap_or_else(|e| std::panic::resume_unwind(e))
            })
        }
    } else {
        fallback_runtime().block_on(fut)
    }
}
