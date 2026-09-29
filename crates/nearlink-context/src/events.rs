//! Typed events: how plugins observe, intercept and answer — without inventing a second
//! notification mechanism.
//!
//! ## What is here, and what deliberately is not
//!
//! Cordis dispatches events in five modes (`emit`, `waterfall`, `parallel`, `serial`, `bail`),
//! and the mode is part of the event's contract. Three of the five exist here:
//!
//! | Mode | Here | Meaning |
//! |---|---|---|
//! | `emit` | [`Context::emit`] | Observe, in registration order. No return value |
//! | `waterfall` | [`Context::waterfall`] | An around-chain: each listener may **transform the value and delegate**, or **stop the chain** and own the decision |
//! | `bail` | [`Context::bail`] | Ask every listener in order; the first definite answer (`Some`) wins and the rest are not asked |
//!
//! The other two collapse in a synchronous kernel, and saying so is better than faking them:
//!
//! - **`parallel`** — in Cordis it means "all listeners run concurrently and are awaited". Here a
//!   listener is an ordinary synchronous call; "concurrently" has no meaning, and the observable
//!   contract (every listener sees the event, no return value, a slow one delays the dispatch) is
//!   exactly [`Context::emit`]'s. A concurrent variant would need the kernel to own threads or an
//!   executor, which the zero-dependency property forbids — a plugin that wants concurrency spawns
//!   it and reports back through another event.
//! - **`serial`** — in Cordis it means "awaited in registration order, with a return value". In a
//!   synchronous kernel that is [`Context::waterfall`] with listeners that always delegate: ordered,
//!   value-carrying, delegation mandatory. Using the waterfall machinery for it keeps one
//!   implementation instead of two names for one behaviour.
//!
//! ## Registrations are effects, here too
//!
//! Every listener registration returns a [`Disposer`](crate::Disposer) and is recorded on the
//! scope's ledger: unmounting the plugin that subscribed takes its listeners with it. Without
//! that, a plugin that stopped being consulted could leave an interception chain behind — the
//! temporal-composability guarantee would hold for services and not for events, and the half that
//! mattered less would be the half that worked.
//!
//! ## The shape of an interception, by example
//!
//! A policy listener that **annotates and delegates** (the cooperative case — most listeners):
//!
//! ```no_run
//! use nearlink_context::{Context, EventKey};
//!
//! /// The decision object one event carries: which transports may race.
//! struct TransportPlan {
//!     allowed: Vec<String>,
//! }
//! const PLAN: EventKey<TransportPlan> = EventKey::new("transport-plan");
//!
//! let ctx = Context::new();
//! ctx.on_waterfall(PLAN, |plan: &mut TransportPlan, next| {
//!     plan.allowed.retain(|name| name != "webrtc");
//!     next.delegate(); // delegate — this listener only narrows, it does not decide
//! });
//! ```
//!
//! And one that **owns the decision** (returns without delegating — the chain stops there, and
//! downstream listeners see nothing):
//!
//! ```no_run
//! # use nearlink_context::{Context, EventKey};
//! # struct TransportPlan { allowed: Vec<String> }
//! # const PLAN: EventKey<TransportPlan> = EventKey::new("transport-plan");
//! # let ctx = Context::new();
//! ctx.on_waterfall(PLAN, |plan: &mut TransportPlan, _next| {
//!     plan.allowed = vec!["nearlink".into()]; // this listener decides; the chain stops
//! });
//! ```

use crate::{Context, Disposer};
use std::any::{type_name, Any};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// A typed name for an event.
///
/// Like [`crate::Key`], the type parameter binds the payload type to the name once, where the key
/// is declared — so a listener expecting the wrong shape of payload is a compile error, not a
/// runtime downcast failure.
pub struct EventKey<T> {
    name: &'static str,
    _payload: std::marker::PhantomData<fn() -> T>,
}

impl<T: Send + Sync + 'static> EventKey<T> {
    /// Declares an event.
    pub const fn new(name: &'static str) -> Self {
        Self { name, _payload: std::marker::PhantomData }
    }
}

impl<T> EventKey<T> {
    /// The name, for diagnostics.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The payload's Rust type, for conflict messages.
    pub fn type_name(&self) -> &'static str {
        type_name::<T>()
    }
}

impl<T> Clone for EventKey<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for EventKey<T> {}
impl<T> std::fmt::Debug for EventKey<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EventKey({})", self.name)
    }
}
impl<T> PartialEq for EventKey<T> {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}
impl<T> Eq for EventKey<T> {}

/// Which dispatch mode a listener participates in. Part of the event's contract, as in Cordis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventMode {
    /// Observe in registration order ([`Context::emit`]).
    Emit,
    /// Around-chain ([`Context::waterfall`]).
    Waterfall,
    /// First definite answer wins ([`Context::bail`]).
    Bail,
}

/// One registration, erased to its mode's argument shape.
///
/// Three shapes rather than one enum with interior `&mut`s: a listener is invoked through `&`,
/// and a shared reference to a struct holding `&mut` fields cannot use them. Keeping the shapes
/// apart is what lets the typed closures downcast on the way in.
pub(crate) enum StoredListener {
    /// `emit`: observe.
    Emit(Arc<dyn Fn(&(dyn Any + Send + Sync)) + Send + Sync>),
    /// `waterfall`: intercept. The flag is set by a listener that owns the decision.
    Waterfall(Arc<dyn Fn(&mut (dyn Any + Send + Sync), &mut bool) + Send + Sync>),
    /// `bail`: answer. The second argument receives the first `Some`.
    Bail(Arc<dyn Fn(&(dyn Any + Send + Sync), &mut Option<Box<dyn Any + Send + Sync>>) + Send + Sync>),
}

impl StoredListener {
    /// Whether this registration is the same allocation as that one.
    ///
    /// Identity, not equality: two listeners with the same body are two registrations, and
    /// removing both when one unsubscribes is how one plugin's teardown silences another's.
    fn same_as(&self, other: &StoredListener) -> bool {
        match (self, other) {
            (StoredListener::Emit(a), StoredListener::Emit(b)) => Arc::ptr_eq(a, b),
            (StoredListener::Waterfall(a), StoredListener::Waterfall(b)) => Arc::ptr_eq(a, b),
            (StoredListener::Bail(a), StoredListener::Bail(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    /// A clone that shares the same registration (same allocation), for storage and identity.
    fn shared(&self) -> StoredListener {
        match self {
            StoredListener::Emit(inner) => StoredListener::Emit(Arc::clone(inner)),
            StoredListener::Waterfall(inner) => StoredListener::Waterfall(Arc::clone(inner)),
            StoredListener::Bail(inner) => StoredListener::Bail(Arc::clone(inner)),
        }
    }
}

impl From<&StoredListener> for EventMode {
    fn from(stored: &StoredListener) -> Self {
        match stored {
            StoredListener::Emit(_) => Self::Emit,
            StoredListener::Waterfall(_) => Self::Waterfall,
            StoredListener::Bail(_) => Self::Bail,
        }
    }
}

/// The dispatch tables: (event name, mode) → listeners, registration order.
#[derive(Default)]
pub(crate) struct Events {
    listeners: Mutex<BTreeMap<(&'static str, EventMode), Vec<StoredListener>>>,
}

impl Events {
    /// Announces a service change to the `emit`-mode listeners of that event name.
    ///
    /// Used by provision disposers, which hold only a weak reference to this table: the change
    /// must still reach observers when a service goes away with the scope that provided it.
    pub(crate) fn announce(&self, change: &crate::ServiceChange) {
        let name = change.key();
        let listeners: Vec<StoredListener> = self
            .listeners
            .lock()
            .unwrap()
            .get(&(name, EventMode::Emit))
            .map(|list| list.iter().map(StoredListener::shared).collect())
            .unwrap_or_default();
        for stored in listeners {
            if let StoredListener::Emit(listener) = stored {
                listener(change as &(dyn Any + Send + Sync));
            }
        }
    }

    /// Removes every registration that is the same allocation as `listener`.
    pub(crate) fn remove(&self, listener: &StoredListener) {
        let mut map = self.listeners.lock().unwrap();
        for list in map.values_mut() {
            list.retain(|stored| !stored.same_as(listener));
        }
    }
}

impl Context {
    /// Subscribes an observer to an event. See [`Context::emit`].
    pub fn on<F, T>(&self, event: EventKey<T>, listener: F) -> Disposer
    where
        T: Send + Sync + 'static,
        F: Fn(&T) + Send + Sync + 'static,
    {
        let stored = StoredListener::Emit(Arc::new(move |payload: &(dyn Any + Send + Sync)| {
            if let Some(payload) = payload.downcast_ref::<T>() {
                listener(payload);
            }
        }));
        self.store_listener(event.name(), stored, false)
    }

    /// Subscribes an interceptor to an event's waterfall chain. See [`Context::waterfall`].
    ///
    /// Call `delegate()` to continue the chain; returning without it stops the chain — that is the mechanism
    /// for "this listener owns the decision", and the reason a policy plugin can settle an event
    /// without the later listeners even seeing it.
    pub fn on_waterfall<F, T>(&self, event: EventKey<T>, listener: F) -> Disposer
    where
        T: Send + Sync + 'static,
        F: Fn(&mut T, Next<'_>) + Send + Sync + 'static,
    {
        let stored = StoredListener::Waterfall(Arc::new(
            move |value: &mut (dyn Any + Send + Sync), stopped: &mut bool| {
                if let Some(value) = value.downcast_mut::<T>() {
                    listener(value, Next::from(stopped));
                }
            },
        ));
        self.store_listener(event.name(), stored, false)
    }

    /// Like [`Context::on_waterfall`], but placed **before** the ordinary registrations for this
    /// event — for the listener that must see the value first (a policy that decides whether the
    /// rest run at all).
    pub fn on_waterfall_first<F, T>(&self, event: EventKey<T>, listener: F) -> Disposer
    where
        T: Send + Sync + 'static,
        F: Fn(&mut T, Next<'_>) + Send + Sync + 'static,
    {
        let stored = StoredListener::Waterfall(Arc::new(
            move |value: &mut (dyn Any + Send + Sync), stopped: &mut bool| {
                if let Some(value) = value.downcast_mut::<T>() {
                    listener(value, Next::from(stopped));
                }
            },
        ));
        self.store_listener(event.name(), stored, true)
    }

    /// Subscribes a respondent to an event. See [`Context::bail`].
    pub fn on_bail<F, T, R>(&self, event: EventKey<T>, listener: F) -> Disposer
    where
        T: Send + Sync + 'static,
        R: Send + Sync + 'static,
        F: Fn(&T) -> Option<R> + Send + Sync + 'static,
    {
        let stored = StoredListener::Bail(Arc::new(
            move |payload: &(dyn Any + Send + Sync),
                  taken: &mut Option<Box<dyn Any + Send + Sync>>| {
                if taken.is_some() {
                    return; // somebody answered first; the rest are not asked
                }
                if let Some(payload) = payload.downcast_ref::<T>() {
                    if let Some(answer) = listener(payload) {
                        *taken = Some(Box::new(answer));
                    }
                }
            },
        ));
        self.store_listener(event.name(), stored, false)
    }

    /// Dispatches an observation. Listeners run in registration order.
    pub fn emit<T: Send + Sync + 'static>(&self, event: EventKey<T>, payload: &T) {
        let listeners = self.snapshot(event.name(), EventMode::Emit);
        for stored in listeners {
            if let StoredListener::Emit(listener) = stored {
                listener(payload as &(dyn Any + Send + Sync));
            }
        }
    }

    /// Runs an interception chain and returns the value it settled on.
    ///
    /// Each listener sees the value as the previous listener left it. A listener that calls
    /// `next` delegates; one that returns without it stops the chain and owns the decision. With
    /// no listeners the value passes through unchanged — an event nobody intercepts is not an
    /// error.
    pub fn waterfall<T: Send + Sync + 'static>(&self, event: EventKey<T>, value: T) -> T {
        let listeners = self.snapshot(event.name(), EventMode::Waterfall);
        let mut value = value;
        let mut stopped = false;
        for stored in listeners {
            if stopped {
                break;
            }
            if let StoredListener::Waterfall(listener) = stored {
                listener(&mut value, &mut stopped);
            }
        }
        value
    }

    /// Asks every respondent in order; the first `Some` wins.
    ///
    /// Returns `None` when nobody answered — a legitimate answer ("no plugin knows"), and the
    /// caller decides what that means.
    pub fn bail<T, R>(&self, event: EventKey<T>, payload: &T) -> Option<R>
    where
        T: Send + Sync + 'static,
        R: Send + Sync + 'static,
    {
        let listeners = self.snapshot(event.name(), EventMode::Bail);
        let mut taken: Option<Box<dyn Any + Send + Sync>> = None;
        for stored in listeners {
            if taken.is_some() {
                break;
            }
            if let StoredListener::Bail(listener) = stored {
                listener(payload, &mut taken);
            }
        }
        // The typed API stores `R` for this event name under the Bail mode; a mismatch is a
        // programming error on the dispatcher's side, and "no answer" is the honest result.
        taken.and_then(|answer| answer.downcast::<R>().ok().map(|boxed| *boxed))
    }

    fn store_listener(&self, name: &'static str, stored: StoredListener, first: bool) -> Disposer {
        {
            let mut map = self.events.listeners.lock().unwrap();
            let list = map.entry((name, EventMode::from(&stored))).or_default();
            if first {
                list.insert(0, stored.shared());
            } else {
                list.push(stored.shared());
            }
        }
        // The registration is an effect of this scope: dispose the scope (unmount the plugin that
        // subscribed) and the listener goes with it. Removal is by identity — see `same_as`.
        let weak = Arc::downgrade(&self.events);
        let disposer = Disposer::new(Box::new(move || {
            if let Some(events) = weak.upgrade() {
                events.remove(&stored);
            }
        }));
        self.push_effect(disposer.clone());
        disposer
    }

    fn snapshot(&self, name: &'static str, mode: EventMode) -> Vec<StoredListener> {
        self.events
            .listeners
            .lock()
            .unwrap()
            .get(&(name, mode))
            .map(|list| list.iter().map(StoredListener::shared).collect())
            .unwrap_or_default()
    }
}

/// The delegation handle handed to a waterfall listener.
///
/// Calling [`Next::next`] delegates to the rest of the chain. Dropping it without calling —
/// returning from the listener — stops the chain: this listener owns the decision, and later
/// listeners are not consulted. `#[must_use]`, because a listener that intended to delegate and
/// forgot would silently veto everything after it.
#[must_use = "call delegate() to continue, or return without it to own the decision and stop the chain"]
pub struct Next<'a> {
    stopped: &'a mut bool,
    delegated: Cell<bool>,
}

impl<'a> Next<'a> {
    fn from(stopped: &'a mut bool) -> Self {
        Self { stopped, delegated: Cell::new(false) }
    }

    /// Delegates to the rest of the chain.
    ///
    /// Named `delegate` rather than `next`: the listener parameter is conventionally called
    /// `next` (after Cordis), and `next.next()` reads like a stutter. The behaviour is the one
    /// the primer describes — call it and the chain continues past this listener.
    pub fn delegate(self) {
        self.delegated.set(true);
        // Drop then runs with `delegated` set and leaves the flag alone — the chain continues.
    }
}

impl Drop for Next<'_> {
    fn drop(&mut self) {
        if !self.delegated.get() {
            *self.stopped = true;
        }
    }
}
