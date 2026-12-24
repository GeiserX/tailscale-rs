use core::fmt::{Formatter, Write};

use kameo::{
    Actor,
    actor::{ActorRef, WeakActorRef},
    error::SendError,
};

pub(crate) trait ResultExt {
    type T;

    /// Attach actor info to this result if it's an error.
    fn with_actor_info(self, aref: impl Into<ActorInfo>) -> Result<Self::T, Error>;
}

impl<T, E> ResultExt for Result<T, E>
where
    E: Into<Error>,
{
    type T = T;

    fn with_actor_info(self, aref: impl Into<ActorInfo>) -> Result<T, Error> {
        self.map_err(|e| e.into().with_actor_info(aref))
    }
}

/// Errors that may occur while executing or interacting with the runtime.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Error {
    /// Kind of error this is.
    pub kind: ErrorKind,

    /// Rust type name of sent message that caused the error.
    ///
    /// May not be populated if this was not generated as a result of sending a message.
    pub message_ty: Option<&'static str>,

    /// Actor to which the message was being sent (optional).
    ///
    /// May not be populated if either this wasn't from an actor message, or the actor ref
    /// wasn't available when the error was constructed.
    pub target_actor: Option<ActorInfo>,
}

impl Error {
    /// Attach information about a destination actor to this error.
    ///
    /// Typically, `aref` will be `&ActorRef`.
    pub fn with_actor_info(self, aref: impl Into<ActorInfo>) -> Self {
        Self {
            target_actor: Some(aref.into()),
            ..self
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        // format is "sending MESSAGE_TYPE to ACTOR: ERROR_DESC", the complexity is to account for
        // independently-optional fields

        if let Some(ty) = self.message_ty {
            write!(f, "sending {ty}")?;

            if self.target_actor.is_some() {
                f.write_char(' ')?;
            }
        }

        if let Some(actor) = &self.target_actor {
            write!(f, "{actor}")?;
        }

        if self.message_ty.is_some() || self.target_actor.is_some() {
            f.write_str(": ")?;
        }

        self.kind.fmt(f)
    }
}

impl core::error::Error for Error {}

impl From<ts_control::ConfigError> for Error {
    fn from(err: ts_control::ConfigError) -> Self {
        Self {
            kind: ErrorKind::InvalidConfig(err),
            message_ty: None,
            target_actor: None,
        }
    }
}

impl<M, E> From<SendError<M, E>> for Error {
    fn from(err: SendError<M, E>) -> Self {
        Self {
            kind: err.into(),
            message_ty: Some(core::any::type_name::<M>()),
            target_actor: None,
        }
    }
}

/// Info about an actor that caused an error.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ActorInfo {
    /// The Rust type name of the actor.
    pub ty: &'static str,

    /// The actor's unique id.
    pub id: kameo::actor::ActorId,
}

impl<A> From<&ActorRef<A>> for ActorInfo
where
    A: Actor,
{
    fn from(aref: &ActorRef<A>) -> Self {
        Self {
            ty: core::any::type_name::<A>(),
            id: aref.id(),
        }
    }
}

impl<A> From<ActorRef<A>> for ActorInfo
where
    A: Actor,
{
    fn from(aref: ActorRef<A>) -> Self {
        Self::from(&aref)
    }
}

impl<A> From<&WeakActorRef<A>> for ActorInfo
where
    A: Actor,
{
    fn from(aref: &WeakActorRef<A>) -> Self {
        Self {
            ty: core::any::type_name::<A>(),
            id: aref.id(),
        }
    }
}

impl<A> From<WeakActorRef<A>> for ActorInfo
where
    A: Actor,
{
    fn from(aref: WeakActorRef<A>) -> Self {
        Self::from(&aref)
    }
}

impl core::fmt::Display for ActorInfo {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}({})", self.ty, self.id)
    }
}

/// Kinds of errors that may occur while running the runtime.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ErrorKind {
    /// An actor that was expected to be available was unreachable, probably because it
    /// either panicked or exited. It's unlikely this operation can be retried successfully.
    ActorGone,

    /// The actor replied with an error.
    ReplyErr,

    /// The target actor's mailbox was full.
    MailboxFull,

    /// An operation timed out.
    Timeout,

    /// A netstack-only operation was attempted on a runtime running in TUN transport mode (no
    /// userspace application netstack exists in that mode).
    UnsupportedInTunMode,

    /// TUN transport mode was requested but the TUN device could not be created (e.g. missing
    /// root/CAP_NET_ADMIN), or the runtime was built without the `tun` feature.
    TunUnavailable,

    /// The network monitor was requested (`Config::network_monitor == true`) but the runtime was
    /// built without the `network-monitor` feature, so the supervisor could not be spawned. A
    /// config/build mismatch knowable at spawn time; never silently ignored (mirrors
    /// [`TunUnavailable`](Self::TunUnavailable)).
    NetworkMonitorUnavailable,

    /// The lookup needs the first netmap, and control refused this node's credentials
    /// ([`RegistrationError::is_permanent`](crate::RegistrationError::is_permanent)).
    /// [`Runtime::device_state`](crate::Runtime::device_state) has the reason.
    RegistrationRefused,

    /// The caller reported the state of the network while the built-in monitor
    /// reports it. That one runs with `Config::network_monitor`, and always in TUN mode on Windows.
    NetworkMonitorActive,

    /// Another runtime held the configured profile directory's Tailnet-Lock chain
    /// ([`netmap_cache_dir`](ts_control::Config::netmap_cache_dir)) for the whole start-up wait:
    /// one runtime owns a directory at a time. Retry once the other runtime has stopped.
    ProfileBusy,

    /// The caller supplied an invalid or unsupported configuration.
    InvalidConfig(ts_control::ConfigError),

    /// Host route programming failed in TUN mode; previous routes were kept and details were
    /// recorded in router health.
    HostRoutesFailed,
}

impl core::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ActorGone => write!(f, "expected actor is unreachable"),
            Self::ReplyErr => write!(f, "actor replied with an error"),
            Self::MailboxFull => write!(f, "actor's mailbox was full"),
            Self::Timeout => write!(f, "operation timed out"),
            Self::UnsupportedInTunMode => {
                write!(f, "netstack operation unsupported in TUN transport mode")
            }
            Self::TunUnavailable => write!(f, "TUN transport unavailable"),
            Self::NetworkMonitorActive => {
                write!(f, "the built-in network monitor reports the network state")
            }
            Self::NetworkMonitorUnavailable => write!(
                f,
                "network monitor requested but the `network-monitor` feature is not enabled"
            ),
            Self::RegistrationRefused => write!(f, "control refused to register this node"),
            Self::ProfileBusy => write!(f, "the profile directory is held by another runtime"),
            Self::InvalidConfig(err) => write!(f, "invalid configuration: {err}"),
            Self::HostRoutesFailed => {
                write!(f, "host route programming failed; the log has the reason")
            }
        }
    }
}

impl<M, E> From<SendError<M, E>> for ErrorKind {
    fn from(err: SendError<M, E>) -> Self {
        match err {
            SendError::ActorNotRunning(_) | SendError::ActorStopped => ErrorKind::ActorGone,
            SendError::HandlerError(_) => ErrorKind::ReplyErr,
            SendError::MailboxFull(..) => ErrorKind::MailboxFull,
            SendError::Timeout(_) => ErrorKind::Timeout,
        }
    }
}
