//! Bind callbacks to the current guest's resources. Compiled functions retain
//! only this slot and function pointers, so reset drops every resource together.
use std::path::PathBuf;

use crossbeam_channel::Receiver;
use extism::{CurrentPlugin, Function, UserData, Val, ValType};
use rosec_core::config::TlsMode;

use crate::{host_file, host_http, host_watch};

pub(crate) struct GuestHostState {
    pub(crate) http: host_http::HttpState,
    pub(crate) file: host_file::FileState,
    pub(crate) watch: host_watch::WatchState,
}

pub(crate) struct HostBindings(UserData<Option<GuestHostState>>);

type HostCallback<T> =
    fn(&mut CurrentPlugin, &[Val], &mut [Val], &mut T) -> Result<(), extism::Error>;

impl GuestHostState {
    fn new(tls: &TlsMode, file: host_file::FileState) -> (Self, Receiver<host_watch::WatchEvent>) {
        let (watch, events) = host_watch::new_watch_state(&file.allowed);
        (
            Self {
                http: host_http::new_http_state(tls),
                file,
                watch,
            },
            events,
        )
    }
}

impl HostBindings {
    pub(crate) fn unbound() -> Self {
        Self(UserData::new(None))
    }

    pub(crate) fn new(
        tls: &TlsMode,
        files: &[PathBuf],
    ) -> (Self, Receiver<host_watch::WatchEvent>) {
        let (state, events) = GuestHostState::new(tls, host_file::new_file_state(files));
        (Self(UserData::new(Some(state))), events)
    }

    pub(crate) fn reset(
        &self,
        tls: &TlsMode,
        files: &host_file::FileState,
    ) -> anyhow::Result<Receiver<host_watch::WatchEvent>> {
        let (fresh, events) = GuestHostState::new(tls, files.clone());
        *self
            .0
            .get()?
            .lock()
            .map_err(|_| anyhow::anyhow!("guest host state poisoned"))? = Some(fresh);
        Ok(events)
    }

    pub(crate) fn bind<T: 'static>(
        &self,
        namespace: &str,
        name: &str,
        input: impl IntoIterator<Item = ValType>,
        output: impl IntoIterator<Item = ValType>,
        select: fn(&mut GuestHostState) -> &mut T,
        callback: HostCallback<T>,
    ) -> Function {
        Function::new(
            name,
            input,
            output,
            self.0.clone(),
            move |plugin, input, output, slot| {
                let state = slot.get()?;
                let mut state = state
                    .lock()
                    .map_err(|_| anyhow::anyhow!("guest host state poisoned"))?;
                let guest = state
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("guest host state is unbound"))?;
                callback(plugin, input, output, select(guest))
            },
        )
        .with_namespace(namespace)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use extism::{Manifest, Plugin, PluginBuilder, Wasm};

    #[test]
    fn fresh_binding_is_available_during_wasm_start() {
        let wasm = br#"(module
            (import "extism:host/user" "check_binding" (func $check_binding))
            (func $start call $check_binding)
            (start $start)
            (func (export "init") (result i32) i32.const 0)
        )"#;
        let bindings = HostBindings::unbound();
        let check = bindings.bind(
            "extism:host/user",
            "check_binding",
            [],
            [],
            |state| &mut state.watch,
            |_, _, _, _| Ok(()),
        );
        let compiled = PluginBuilder::new(Manifest::new([Wasm::data(wasm.to_vec())]))
            .with_functions([check])
            .compile()
            .unwrap();

        for _ in 0..2 {
            let _events = bindings
                .reset(&TlsMode::Bundled, &host_file::new_file_state(&[]))
                .unwrap();
            let mut plugin = Plugin::new_from_compiled(&compiled).unwrap();
            plugin.call::<(), ()>("init", ()).unwrap();
        }
    }
}
