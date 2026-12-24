//! Cross-OS `waypipe` `AF_UNIX` forwarding plans for Linux microVMs on Linux and macOS hosts.
//!
//! Inside the Linux guest, `CGROUP_SOCK_ADDR` (`sockbridge-unix-connect` /
//! `bpf_sock_addr_set_sun_path`) redirects `connect(2)` from `guest_sun_path` to `bridge_sun_path`
//! before path resolution so display clients avoid `ENOENT` races. On macOS hosts, the host-side
//! `AF_UNIX` socket path is validated against Darwin's 104-byte `sockaddr_un.sun_path` limit and
//! Linux abstract-namespace sockets are rejected for the host endpoint.

use std::borrow::Cow;

use fabric_schema::identity::EntityId;
use fabric_traits::{FabricError, FabricResult, HostAdoptionBridge, LoopbackScope, RouteTableSync};
use serde::{Deserialize, Serialize};
use sockbridge_common::{SunPathBuf, SUN_PATH_LEN};
use thiserror::Error;

use crate::ebpf_model::{EbpfHookError, SockStorageTracker, UnixSocketKind};
use crate::{SockbridgeController, UnixBind};

/// Linux `sizeof(sockaddr_un.sun_path)` used inside Linux microVM guests.
pub const LINUX_SUN_PATH_LEN: usize = SUN_PATH_LEN;

/// Darwin/macOS `sizeof(sockaddr_un.sun_path)` used for host-side `AF_UNIX` endpoints.
pub const MACOS_SUN_PATH_LEN: usize = 104;

/// Role of a `waypipe` process participating in a microVM display socket bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WaypipeRole {
    /// Guest-side client connecting forwarded display apps to the bridge socket.
    Client,
    /// Host-side server bridging the forwarded stream to the compositor socket.
    Server,
}

impl WaypipeRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
        }
    }
}

/// Validation or registration failure for a [`WaypipePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WaypipeError {
    #[error("waypipe {field} path must not be empty")]
    EmptyPath { field: &'static str },
    #[error("waypipe {field} pathname socket must not contain interior NUL bytes")]
    InteriorNul { field: &'static str },
    #[error("waypipe {field} path length {len} exceeds limit {max}")]
    PathTooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
    #[error("waypipe guest and bridge socket paths must differ: {0}")]
    SelfRedirect(String),
    #[error("abstract AF_UNIX namespace is not supported on macOS host sockets: {0}")]
    UnsupportedAbstractOnHost(String),
    #[error("waypipe hook registration failed: {0}")]
    Hook(#[from] EbpfHookError),
}

/// Validated `waypipe` socket-forwarding plan spanning a Linux guest and Linux or macOS host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaypipePlan {
    pub role: WaypipeRole,
    pub guest_sun_path: String,
    pub bridge_sun_path: String,
    pub host_sun_path: Option<String>,
    pub abstract_ns: bool,
    pub disable_gpu: bool,
}

impl WaypipePlan {
    /// Builds a validated `waypipe` forwarding plan for a Linux guest socket redirect.
    pub fn new(
        role: WaypipeRole,
        guest_sun_path: impl Into<String>,
        bridge_sun_path: impl Into<String>,
        abstract_ns: bool,
    ) -> Result<Self, WaypipeError> {
        let guest_sun_path = guest_sun_path.into();
        let bridge_sun_path = bridge_sun_path.into();

        Self::validate_sun_path("guest", &guest_sun_path, abstract_ns, LINUX_SUN_PATH_LEN)?;
        Self::validate_sun_path("bridge", &bridge_sun_path, abstract_ns, LINUX_SUN_PATH_LEN)?;

        if guest_sun_path == bridge_sun_path {
            return Err(WaypipeError::SelfRedirect(guest_sun_path));
        }

        Ok(Self {
            role,
            guest_sun_path,
            bridge_sun_path,
            host_sun_path: None,
            abstract_ns,
            disable_gpu: false,
        })
    }

    /// Attaches and validates the host-side `AF_UNIX` endpoint (`104`-byte limit and no abstract
    /// namespace on macOS hosts; `108`-byte limit on Linux hosts).
    pub fn with_host_socket(
        mut self,
        host_sun_path: impl Into<String>,
        host_is_macos: bool,
    ) -> Result<Self, WaypipeError> {
        let host_sun_path = host_sun_path.into();
        let host_is_abstract = host_sun_path.as_bytes().first() == Some(&0);
        if host_is_macos && host_is_abstract {
            return Err(WaypipeError::UnsupportedAbstractOnHost(host_sun_path));
        }
        let max_len = if host_is_macos {
            MACOS_SUN_PATH_LEN
        } else {
            LINUX_SUN_PATH_LEN
        };
        Self::validate_sun_path("host", &host_sun_path, host_is_abstract, max_len)?;
        self.host_sun_path = Some(host_sun_path);
        Ok(self)
    }

    /// Disables GPU buffer sharing (`--no-gpu`), recommended for software `virtio-gpu` / CVMs.
    pub fn with_disable_gpu(mut self, disable_gpu: bool) -> Self {
        self.disable_gpu = disable_gpu;
        self
    }

    /// Validates a `sun_path` string against OS `sockaddr_un` byte limits and NUL rules.
    pub fn validate_sun_path(
        field: &'static str,
        path: &str,
        abstract_ns: bool,
        max_len: usize,
    ) -> Result<(), WaypipeError> {
        let bytes = path.as_bytes();
        if bytes.is_empty() || (abstract_ns && bytes == [0]) {
            return Err(WaypipeError::EmptyPath { field });
        }
        if abstract_ns {
            let encoded_len = if bytes.first() == Some(&0) {
                bytes.len()
            } else {
                bytes.len().saturating_add(1)
            };
            if encoded_len > max_len {
                return Err(WaypipeError::PathTooLong {
                    field,
                    len: encoded_len,
                    max: max_len,
                });
            }
            return Ok(());
        }
        if bytes.contains(&0) {
            return Err(WaypipeError::InteriorNul { field });
        }
        // Pathname sockets require room for the trailing NUL terminator.
        let max_pathname = max_len.saturating_sub(1);
        if bytes.len() > max_pathname {
            return Err(WaypipeError::PathTooLong {
                field,
                len: bytes.len(),
                max: max_pathname,
            });
        }
        Ok(())
    }

    /// Encodes `bridge_sun_path` as the `sockbridge-unix-connect` program passes it to the kernel.
    pub fn to_bpf_sun_path_buf(&self) -> Result<SunPathBuf, WaypipeError> {
        self.encode("bridge", &self.bridge_sun_path)
    }

    /// Encodes `guest_sun_path` as the `sockbridge-unix-connect` program reads it from a `connect(2)`.
    pub fn guest_sun_path_buf(&self) -> Result<SunPathBuf, WaypipeError> {
        self.encode("guest", &self.guest_sun_path)
    }

    /// Canonical `sun_path` bytes of `path`, with the leading NUL that an abstract name may leave out.
    fn encode(&self, field: &'static str, path: &str) -> Result<SunPathBuf, WaypipeError> {
        Self::validate_sun_path(field, path, self.abstract_ns, LINUX_SUN_PATH_LEN)?;
        SunPathBuf::new(self.guest_name(path).as_bytes()).ok_or(WaypipeError::EmptyPath { field })
    }

    /// A name inside the guest as `sun_path` spells it: an abstract one starts with NUL, which the plan may leave out.
    fn guest_name<'a>(&self, path: &'a str) -> Cow<'a, str> {
        if self.abstract_ns && !path.starts_with('\0') {
            Cow::Owned(format!("\0{path}"))
        } else {
            Cow::Borrowed(path)
        }
    }

    /// Has `host` project the host socket of the plan into the guest under the bridge name, so that a client which connects to the guest name and is redirected reaches the socket of the host.
    ///
    /// # Errors
    ///
    /// [`FabricError::InvalidState`] for a plan without a host socket ([`Self::with_host_socket`]), and whatever the host refuses the projection with.
    pub async fn project_host_socket<H: HostAdoptionBridge + ?Sized>(
        &self,
        host: &H,
    ) -> FabricResult<()> {
        let host_sun_path = self.host_sun_path.as_deref().ok_or_else(|| {
            FabricError::InvalidState("the waypipe plan names no host socket".into())
        })?;
        host.project_host_socket(host_sun_path, &self.guest_name(&self.bridge_sun_path))
            .await
    }

    /// Returns shell-free `waypipe` command arguments for this plan.
    pub fn waypipe_args(&self) -> Vec<String> {
        let mut args = vec!["--socket".to_string(), self.bridge_sun_path.clone()];
        if self.disable_gpu {
            args.push("--no-gpu".to_string());
        }
        args.push(self.role.as_str().to_string());
        args
    }

    /// Registers the `guest_sun_path -> bridge_sun_path` rewrite into a [`SockStorageTracker`].
    pub fn register(&self, tracker: &mut SockStorageTracker) -> Result<(), WaypipeError> {
        tracker.register_sun_path_rewrite(&self.guest_sun_path, &self.bridge_sun_path)?;
        Ok(())
    }

    /// Reserves the guest `AF_UNIX` name for a stream socket bound as `sock_cookie` and registers the `waypipe` redirect in `controller`. The socket is published once [`SockbridgeController::listen_unix_socket`] sees it listen.
    pub async fn bind_and_register<S: RouteTableSync>(
        &self,
        controller: &SockbridgeController<S>,
        sock_cookie: u64,
        entity_id: EntityId,
        scope: LoopbackScope,
    ) -> FabricResult<u32> {
        controller
            .bind_unix_socket(
                UnixBind {
                    sock_cookie,
                    entity_id,
                    sun_path: &self.guest_sun_path,
                    abstract_ns: self.abstract_ns,
                    kind: UnixSocketKind::Stream,
                    scope,
                },
                Some(&self.bridge_sun_path),
            )
            .await
    }
}
