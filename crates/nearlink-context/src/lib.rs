//! # nearlink-context
//!
//! The composition kernel: one context that mediates every contribution, so that what a program is
//! made of can be decided at runtime instead of at compile time.
//!
//! ## Why this exists
//!
//! NearLink's plugin system replaced *the punch* with an interchangeable object. That is one
//! extension point. Everything else — which techniques exist, what the diagnostics can see, where
//! outcomes are recorded, how a session is serviced — was wired by `use` statements, which means a
//! build either has a capability or does not, and changing the set means changing the source.
//!
//! Two mechanisms from Cordis (<https://github.com/cordiverse/cordis>, the framework under DeepSeek's
//! `dsh` harness) turn that inside out, and this crate implements them.
//!
//! ## One: registrations are reversible effects
//!
//! Nothing contributes by mutating a static. Every contribution goes through [`Context::effect`],
//! which hands back a [`Disposer`]: the runtime holds the inverse, and the scope's ledger unwinds it
//! — **newest first, on unload**. This is Cordis's *temporal composability*: "the ability to
//! completely revert a component's side effects upon removal".
//!
//! That is a different guarantee from "the plugin is no longer called". A technique that stopped
//! being called but whose socket, thread and registry entry are still there has not been removed; it
//! has been hidden, and the difference shows up as a resource that leaks every time somebody changes
//! their mind.
//!
//! ## Two: dependencies are declared, and activation reacts to them
//!
//! A plugin states which services it needs ([`Plugin::needs`]). Until they exist it is *mounted but
//! pending*; when the last one appears it activates; when one disappears it deactivates **and its
//! effects unwind**; when the service comes back, so does it. This is Cordis's *spatial
//! composability*: "declare and reactively manage inter-component dependencies".
//!
//! The alternative — boot ordering by hand — has a failure mode that stays invisible until it
//! matters: the order is expressed nowhere, so the day someone mounts in a different order the
//! program behaves differently and nothing says which order was intended.
//!
//! ## Three: nothing is exempt
//!
//! There is no privileged core to patch: techniques, the technique registry, diagnostics and the
//! record store are all services *provided through this context*, and a build is whatever set of
//! plugins is mounted. What is **not** here is as deliberate as what is: encryption, the handshake,
//! the link state machine and the authorization path are not mountable capabilities, and no
//! composition file can name them. See `nearlink-engine`'s catalogue and the workspace's
//! `参考/技术方向-一切皆插件与可逆效果.md` — that boundary is the point, not a gap.
//!
//! ## What it refuses to do
//!
//! - **A failed plugin does not disappear.** [`Context::diagnostics`] reports failed, pending and
//!   deactivated plugins by name, because "nothing happened" and "something failed" must never look
//!   the same to whoever reads the diagnosis afterwards.
//! - **A dependency a plugin requires but did not declare fails loudly**, at activation, by name.
//!   The declaration decides *when* it runs; the requirement decides *whether it can*.
//! - **Two services under one name with different types is a conflict**, refused at the point of
//!   provision rather than downcast-failed later at the point of use.
//! - **A failed plugin does not retry by itself.** Retrying on every service change would turn a
//!   plugin that cannot work here into a loop; it becomes runnable again when it is mounted again,
//!   and the diagnostic saying why it failed is what makes that a decision rather than a guess.
//!
//! ## Shape
//!
//! ```no_run
//! use nearlink_context::{Context, Key, Plugin};
//!
//! const GREETING: Key<String> = Key::new("greeting");
//!
//! struct Greeter;
//! impl Plugin for Greeter {
//!     fn name(&self) -> &str { "greeter" }
//!     fn needs(&self) -> Vec<nearlink_context::ServiceKey> { vec![GREETING.name()] }
//!     fn apply(&self, ctx: &Context) -> Result<(), String> {
//!         let greeting = ctx.require(GREETING)?;
//!         println!("{greeting}");
//!         Ok(())
//!     }
//! }
//!
//! let ctx = Context::new();
//! let mounted = ctx.mount(Box::new(Greeter));   // pending: nothing to greet yet
//! ctx.provide(GREETING, "hello".to_string()).expect("nothing else claims this name");
//! assert_eq!(mounted.state(), nearlink_context::PluginState::Active);
//! ```
//!
//! ## Asynchrony: why this kernel has none, and what a plugin does instead
//!
//! Cordis's lifecycle is asynchronous: a plugin's setup may await, and the framework tracks a fiber
//! through `PENDING → LOADING → ACTIVE → UNLOADING → DISPOSED`. This kernel is deliberately
//! **synchronous**, and the decision is worth stating rather than leaving as a gap someone rediscovers:
//!
//! - **A dependency would be the whole cost.** Async in Rust means an executor, a runtime, and a
//!   vocabulary (`Future`, `Pin`, `Waker`) that every plugin author must then carry. This crate's
//!   zero-dependency property is what lets it sit under everything in the workspace and stay auditable;
//!   an executor — whether a hand-written one or tokio — would end both.
//! - **The work that needs to be asynchronous is not the kernel's work.** What a plugin wants to do
//!   asynchronously is *its own*: open a socket, wait on a peer, run a loop. A punch technique is
//!   already a blocking call with a budget, and the registry races techniques on threads. So the
//!   pattern is: **a plugin starts its own thread or task, reports through a service or an event, and
//!   its teardown joins or cancels it from inside its disposer** — which is exactly what the effect
//!   ledger is for, and the reason a plugin's scope exists.
//!
//! What is genuinely lost, stated honestly: a plugin whose *activation* must await something (a
//! login handshake, a downloaded key) cannot express "I am loading" as a distinct state — it becomes
//! active and then reports failure through its diagnostics, or it keeps its work in a task and
//! publishes the service when ready. Both are workable; neither is as tidy as an async mount. If that
//! tidy version is ever needed, the change is **additive**: an `AsyncPlugin` alongside `Plugin` plus a
//! runtime the *host* supplies, leaving every existing plugin untouched.
//!
//! ## The one simplification that *was* here, and is gone
//!
//! This section used to say that services are **tree-global** and that a scope cannot shadow its
//! parent — the one simplification the kernel made on purpose, with the note that adding shadowing
//! later would be additive.
//!
//! Shadowing is implemented now, so the simplification is gone and this records what replaced it,
//! because the *reason* it was deferred is what someone will want if it ever needs revisiting:
//!
//! - **Lookup walks a scope chain, nearest first.** A child's provision is what the subtree below it
//!   sees; the rest of the tree is untouched, and disposing the child reveals what it shadowed —
//!   the same revertible-provision property services already had, now per scope.
//! - **Shadowing across scopes may change the type**; two types under one name *within* one scope are
//!   still refused, because that is a mistake whose symptom would appear at the point of use.
//! - **A plugin's provisions land on the scope it was mounted on, not on its own.** Its own scope
//!   owns the ledger (so unmounting is complete); the services go to the shared repository, because a
//!   plugin whose services only it could see would have contributed nothing and activation chains
//!   would never run. Getting this wrong was the first version's mistake, and the test that caught it
//!   is `a_plugin_provides_to_the_shared_repository_not_to_a_private_shadow`.
#![deny(missing_docs)]

use std::any::{type_name, Any};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

pub mod events;
pub use events::{EventKey, EventMode, Next};

/// The name of a service, as an opaque string for declarations and diagnostics.
///
/// A plain `&'static str` rather than the key type itself, because the places that need a name — a
/// plugin's declaration, a diagnostic, a refusal message — should not have to carry the service's
/// Rust type around to talk about it.
pub type ServiceKey = &'static str;

/// A typed name for a service.
///
/// The type parameter is what makes `ctx.get(KEY)` hand back the right thing and nothing else: name
/// and type are bound once, where the key is declared, instead of at every call site.
/// `PhantomData<fn() -> T>` rather than `PhantomData<T>` so that a key stays `Copy` and
/// `Send + Sync` whatever the service is.
pub struct Key<T> {
    name: ServiceKey,
    _service: std::marker::PhantomData<fn() -> T>,
}

impl<T: Send + Sync + 'static> Key<T> {
    /// Declares a service.
    ///
    /// The name is the identity: two keys with the same name are the same service, and providing
    /// them with different types is refused rather than discovered later.
    pub const fn new(name: ServiceKey) -> Self {
        Self { name, _service: std::marker::PhantomData }
    }
}

impl<T> Key<T> {
    /// The name, for declarations and diagnostics.
    pub const fn name(&self) -> ServiceKey {
        self.name
    }

    /// The service's Rust type, for conflict messages.
    pub fn type_name(&self) -> &'static str {
        type_name::<T>()
    }
}

impl<T> Clone for Key<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for Key<T> {}
impl<T> std::fmt::Debug for Key<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({})", self.name)
    }
}
impl<T> PartialEq for Key<T> {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}
impl<T> Eq for Key<T> {}

/// What happened to a service.
///
/// Announced so that reactivity is not a private arrangement between the kernel and its own
/// bookkeeping: a plugin may subscribe to the same signal the activation rules use
/// ([`Context::on_change`]), which is how "when a provider appears, do this" is expressed without
/// anyone inventing a second notification mechanism.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceChange {
    /// A service became available.
    Provided {
        /// Which service.
        key: ServiceKey,
        /// Who provided it, when the provision came from a mounted plugin.
        by: Option<String>,
    },
    /// A service became available under a name that already had one.
    Replaced {
        /// Which service.
        key: ServiceKey,
        /// Who provided the new one.
        by: Option<String>,
    },
    /// A service went away, taking with it everything that depended on it.
    Removed {
        /// Which service.
        key: ServiceKey,
    },
}

impl ServiceChange {
    /// Which service this is about.
    pub fn key(&self) -> ServiceKey {
        match self {
            Self::Provided { key, .. } | Self::Replaced { key, .. } | Self::Removed { key } => key,
        }
    }
}

/// Where a mounted plugin is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginState {
    /// Mounted, waiting for services it declared.
    ///
    /// Waiting is not failing — but it is visible ([`Context::pending`]), because a plugin waiting
    /// forever for a service nobody provides looks exactly like one that works and does nothing.
    Pending,
    /// Applied. Its contributions are in force.
    Active,
    /// Tried to apply and returned an error. It contributed nothing, and the reason is kept.
    Failed,
    /// Was active and stopped because a service it declared went away. Its effects unwound, and it
    /// comes back if the service does.
    Deactivated,
}

/// A plugin: something that contributes to a context.
///
/// One trait, applied by the kernel, with the contributions made through the `Context` it is handed.
/// There is no separate registration step and no way to contribute outside it — a plugin that
/// reached around the context would have effects nothing could unwind.
pub trait Plugin: Send + Sync + 'static {
    /// Names this plugin. Used in diagnostics, and as the label on everything it provides, so that
    /// "who provided this service" has an answer.
    fn name(&self) -> &str;

    /// The services this plugin needs before it can be applied.
    ///
    /// A *coeffect* declaration in Cordis's sense: it decides when the plugin runs, and its absence
    /// delays the plugin rather than failing it. The services themselves are looked up through the
    /// context inside [`Plugin::apply`]. Declaring one that is never required merely delays the
    /// plugin; requiring one that was never declared fails at activation. Both are visible, neither
    /// is silent.
    fn needs(&self) -> Vec<ServiceKey> {
        Vec::new()
    }

    /// Contributes to the context.
    ///
    /// Everything it contributes goes through `ctx`, which is what makes unloading complete. An
    /// error is a refusal reported by name, not a panic: a plugin that cannot work here has not
    /// broken the program.
    fn apply(&self, ctx: &Context) -> Result<(), String>;
}

impl<F> Plugin for F
where
    F: Fn(&Context) -> Result<(), String> + Send + Sync + 'static,
{
    fn name(&self) -> &str {
        "anonymous"
    }
    fn apply(&self, ctx: &Context) -> Result<(), String> {
        self(ctx)
    }
}

/// A key that exists but the context cannot hand over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingService {
    /// Which service.
    pub key: ServiceKey,
    /// Its declared type.
    pub expected: &'static str,
}

impl std::fmt::Display for MissingService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no `{}` service is provided (expected `{}`)", self.key, self.expected)
    }
}

impl std::error::Error for MissingService {}

/// So a plugin can write `ctx.require(KEY)?` in an `apply` that returns the kernel's refusal string.
///
/// Without this the most common line in any plugin would need an explicit `map_err`, and the
/// conversion it would perform is exactly this one — spelled out once instead of at every call site.
impl From<MissingService> for String {
    fn from(error: MissingService) -> Self {
        error.to_string()
    }
}

/// Something the composition layer should be able to explain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Diagnostic {
    /// A mounted plugin is waiting for services that do not exist yet.
    Pending {
        /// The plugin.
        plugin: String,
        /// What it is waiting for.
        missing: Vec<ServiceKey>,
    },
    /// A plugin's `apply` returned an error.
    Failed {
        /// The plugin.
        plugin: String,
        /// What it said.
        reason: String,
    },
    /// A plugin stopped because a service it declared went away.
    Deactivated {
        /// The plugin.
        plugin: String,
        /// What disappeared.
        missing: Vec<ServiceKey>,
    },
    /// A service was offered under a name that already has one, with a different type.
    ///
    /// The existing type cannot be named: `dyn Any` erases it, and inventing a name for it would be
    /// worse than saying only what is known.
    ServiceTypeConflict {
        /// The name being claimed.
        key: ServiceKey,
        /// The type attempting to claim it.
        incoming: &'static str,
    },
    /// A service took a name that already had one. Allowed — replacing a capability is the point —
    /// but worth saying out loud, because a silent replacement looks identical to a typo.
    ServiceReplaced {
        /// The name.
        key: ServiceKey,
        /// Who provided the new one, when it came from a mounted plugin.
        by: Option<String>,
    },
}

impl Diagnostic {
    /// Whether this is something going wrong, as opposed to something being said.
    ///
    /// `Pending` is not a fault: a plugin waiting for a service a later mount provides is the
    /// mechanism working. It is reported because *staying* pending is a fact about the machine, and
    /// only the reader knows whether the wait has gone on too long.
    pub fn is_fault(&self) -> bool {
        matches!(
            self,
            Self::Failed { .. } | Self::ServiceTypeConflict { .. } | Self::Deactivated { .. }
        )
    }
}

/// A handle whose disposal unwinds what it stands for.
///
/// **The scope is the owner; this handle is for undoing it early.** Every contribution is registered
/// through a context, and that context's ledger already holds a handle to the same registration, so
/// dropping the one returned here does not leak anything — the scope will dispose it. That is why
/// this type is not `#[must_use]`: marking it so would fire on the single most common line in a
/// plugin (`ctx.provide(...)?`) and teach people to write `let _ =` to silence a warning that is
/// not telling them anything.
///
/// What is *not* automatic is disposal of the scope itself: a plugin's scope is disposed when it is
/// unmounted or deactivated, and a top-level context is disposed when the program shuts down. An
/// effect whose scope is never disposed is never undone — that is the real cost of forgetting, and
/// no attribute on a handle can express it.
///
/// Cloning shares the registration: whichever handle is disposed first runs the undo, and the other
/// finds nothing left to do. That is what makes "the scope unwinds it" and "the caller unwinds it
/// early" both safe.
pub struct Disposer {
    action: Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>,
}

impl Clone for Disposer {
    fn clone(&self) -> Self {
        Self { action: Arc::clone(&self.action) }
    }
}

impl std::fmt::Debug for Disposer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Disposer({})", if self.is_disposed() { "disposed" } else { "live" })
    }
}

impl Disposer {
    fn new(action: Box<dyn FnOnce() + Send>) -> Self {
        Self { action: Arc::new(Mutex::new(Some(action))) }
    }

    /// Undoes the contribution. Idempotent: disposing twice does nothing the second time.
    pub fn dispose(self) {
        let action = self.action.lock().unwrap().take();
        if let Some(action) = action {
            action();
        }
    }

    /// Whether this contribution is already undone.
    pub fn is_disposed(&self) -> bool {
        self.action.lock().unwrap().is_none()
    }
}

/// State shared by every handle onto one context tree.
///
/// Services are **not** here: they live on the scopes that provided them, so that a child can
/// shadow a parent and a scope's disposal reveals what it shadowed. What stays here is what is
/// genuinely tree-wide: the plugins, the diagnostics, the listeners and the activation loop.
#[derive(Default)]
struct Inner {
    /// Every plugin mounted in this tree.
    plugins: Mutex<Vec<PluginEntry>>,
    /// Things worth telling someone about.
    diagnostics: Mutex<Vec<Diagnostic>>,
    /// Service-change listeners.
    listeners: Mutex<Vec<Arc<dyn Fn(&ServiceChange) + Send + Sync>>>,
    /// Serialises the activation loop: nested operations mark the kernel dirty, and the outermost
    /// one runs the loop until it settles.
    reconciling: AtomicBool,
    dirty: AtomicBool,
    next_id: AtomicU64,
}

/// One scope's own bookkeeping. Every `Context` handle has one; scopes form a chain.
#[derive(Default)]
struct Scope {
    /// Stable identity, so the plugins mounted on this scope can be found again. A scope is a
    /// place things are mounted *on*, and "unmount everything here" has to mean this scope and
    /// not the tree — a plugin's own scope, for instance, has nothing mounted on it, and
    /// disposing it must not take the whole composition down with it.
    id: u64,
    /// The enclosing scope, if any. Lookup walks this chain, which is what makes a child's
    /// provision *shadow* its parent's for the subtree below the child — most specific wins.
    parent: Option<Arc<Scope>>,
    /// What this scope contributed, oldest first. Disposal walks it in reverse.
    ledger: Mutex<Vec<Disposer>>,
    /// Services provided **on this scope**, name → stack (newest provision visible).
    ///
    /// Per scope rather than tree-global so that (a) a child can shadow a parent, and (b)
    /// disposing a scope removes exactly its own services and reveals whatever they shadowed —
    /// the same revertible-provision property the kernel already had, now per scope.
    services: Mutex<BTreeMap<ServiceKey, Vec<Arc<dyn Any + Send + Sync>>>>,
    /// Who this scope belongs to — a plugin's name, so services can be attributed.
    owner: Option<String>,
}

impl Scope {
    /// The visible provision of `name` on this scope's stack.
    fn top(&self, name: &str) -> Option<Arc<dyn Any + Send + Sync>> {
        self.services
            .lock()
            .unwrap()
            .get(name)
            .and_then(|stack| stack.last().cloned())
    }

    /// Whether this scope's stack for `name` holds anything.
    fn holds(&self, name: &str) -> bool {
        self.services.lock().unwrap().get(name).is_some_and(|stack| !stack.is_empty())
    }
}

struct PluginEntry {
    id: u64,
    /// The scope this plugin was mounted on.
    mounted_on: u64,
    name: String,
    needs: Vec<ServiceKey>,
    plugin: Arc<dyn Plugin>,
    /// The scope holding this plugin's contributions. Disposing it is what makes unloading complete.
    scope: Context,
    state: PluginState,
}

/// One context: a repository of services, an effect ledger, and the event dispatch tables.
///
/// Cloning is cheap and shares the tree. A `Context` obtained from [`Context::child`] is a *scope*:
/// same services, its own ledger, so disposing it unwinds exactly what was contributed through it
/// and nothing else.
#[derive(Clone)]
pub struct Context {
    inner: Arc<Inner>,
    scope: Arc<Scope>,
    events: Arc<events::Events>,
    /// Where provisions made through this handle land.
    ///
    /// Two roles, deliberately different:
    ///
    /// - A **plugin's handle** provides onto the scope it was *mounted on*, so its services are
    ///   visible to sibling plugins — a context is a shared repository, and a plugin that
    ///   provided a service only it could see would have contributed nothing. Its private
    ///   `scope` is still its own **ledger**, so unmounting it removes exactly its provisions
    ///   from the shared map (identity-based removal, already how disposers work).
    /// - An **explicit scope** (`child`) provides onto itself, which is what makes shadowing
    ///   possible: the subtree below it sees its variant, the rest of the tree does not.
    provide_to: Arc<Scope>,
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Context(services={:?}, owner={:?})", self.services(), self.owner())
    }
}

impl Context {
    /// Creates a context, with no services and nothing mounted.
    pub fn new() -> Self {
        let inner = Arc::new(Inner::default());
        let id = inner.next_id.fetch_add(1, Ordering::Relaxed);
        let scope = Arc::new(Scope { id, ..Default::default() });
        Self {
            inner,
            scope: Arc::clone(&scope),
            events: Arc::new(events::Events::default()),
            provide_to: scope,
        }
    }

    /// A new scope in this tree, with its own identity and ledger.
    fn new_scope(&self, owner: Option<String>) -> Self {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let scope = Arc::new(Scope {
            id,
            parent: Some(Arc::clone(&self.scope)),
            ledger: Mutex::new(Vec::new()),
            services: Mutex::new(BTreeMap::new()),
            owner,
        });
        Self {
            inner: Arc::clone(&self.inner),
            // An explicit scope provides onto itself: that is what makes it shadow the enclosing
            // one for the subtree below it. (A plugin's handle — which must NOT shadow, its
            // services belong to the shared repository — is built separately in `mount`.)
            scope: Arc::clone(&scope),
            events: Arc::clone(&self.events),
            provide_to: scope,
        }
    }

    /// Creates a scope: the same services, its own ledger.
    ///
    /// A mounted plugin is applied on its own scope, so "unload this plugin" unwinds everything it
    /// contributed, in reverse order, and touches nothing else.
    pub fn child(&self) -> Self {
        self.new_scope(None)
    }

    /// Creates a scope labelled with an owner, so that what it provides can be attributed.
    pub fn owned_by(&self, owner: impl Into<String>) -> Self {
        self.new_scope(Some(owner.into()))
    }

    /// Who this scope belongs to, if anyone.
    pub fn owner(&self) -> Option<&str> {
        self.scope.owner.as_deref()
    }

    /// Provides a service.
    ///
    /// Disposing the returned handle removes it — and every plugin that declared it stops, with its
    /// effects unwound. Providing the same name again replaces it, which is how a capability is
    /// swapped; providing it with a *different type* is refused, because that mistake's symptom would
    /// otherwise appear much later, at the point of use.
    pub fn provide<T: Send + Sync + 'static>(
        &self,
        key: Key<T>,
        service: T,
    ) -> Result<Disposer, Diagnostic> {
        let name = key.name();
        let installed: Arc<dyn Any + Send + Sync> = Arc::new(service);
        let replaced = {
            let mut services = self.provide_to.services.lock().unwrap();
            let stack = services.entry(name).or_default();
            // The conflict check is against *this scope's* visible provision. A different type
            // under the same name in an enclosing scope is not a conflict — it is a shadow, and
            // shadowing is how one subtree gets a private variant of a shared service. Within
            // one scope, two types under one name is a mistake whose symptom would otherwise
            // appear at the point of use, far from the provision that caused it.
            if let Some(existing) = stack.last() {
                if !existing.is::<T>() {
                    let diagnostic =
                        Diagnostic::ServiceTypeConflict { key: name, incoming: key.type_name() };
                    drop(services);
                    self.push_diagnostic(diagnostic.clone());
                    return Err(diagnostic);
                }
            }
            let replaced = !stack.is_empty();
            stack.push(Arc::clone(&installed));
            replaced
        };

        // Three weak references instead of one strong cycle: the disposer outlives the `Context`
        // it was created from (it lives in a scope's ledger), and a strong edge
        // scope → disposer → context → scope would keep the whole tree alive forever.
        let weak_scope: Weak<Scope> = Arc::downgrade(&self.provide_to);
        let weak_inner: Weak<Inner> = Arc::downgrade(&self.inner);
        let weak_events: Weak<events::Events> = Arc::downgrade(&self.events);
        let disposer = Disposer::new(Box::new(move || {
            let (Some(scope), Some(inner)) = (weak_scope.upgrade(), weak_inner.upgrade()) else {
                return;
            };
            let change = {
                let mut services = scope.services.lock().unwrap();
                let Some(stack) = services.get_mut(name) else { return };
                // Exactly what this provision installed, by identity. A value swapped in by a
                // later provision is not this one's to remove — and removing it anyway is how one
                // plugin's teardown deletes a service another plugin is relying on.
                let was_top = stack.last().is_some_and(|top| Arc::ptr_eq(top, &installed));
                stack.retain(|service| !Arc::ptr_eq(service, &installed));
                let now_empty = stack.is_empty();
                if now_empty {
                    services.remove(name);
                }
                match (was_top, now_empty) {
                    // It was not the visible one: the name still serves what it served before.
                    (false, _) => None,
                    // What it was shadowing becomes visible again, which is a provision as far as
                    // anyone looking the service up is concerned.
                    (true, false) => Some(ServiceChange::Provided { key: name, by: None }),
                    (true, true) => Some(ServiceChange::Removed { key: name }),
                }
            };
            if let Some(change) = change {
                if let Some(events) = weak_events.upgrade() {
                    events.announce(&change);
                }
            }
            inner.dirty.store(true, Ordering::SeqCst);
            reconcile(&inner);
        }));
        self.scope.ledger.lock().unwrap().push(disposer.clone());

        let by = self.owner().map(str::to_string);
        if replaced {
            self.push_diagnostic(Diagnostic::ServiceReplaced { key: name, by: by.clone() });
            self.announce(ServiceChange::Replaced { key: name, by });
        } else {
            self.announce(ServiceChange::Provided { key: name, by });
        }
        self.inner.dirty.store(true, Ordering::SeqCst);
        reconcile(&self.inner);
        Ok(disposer)
    }

    /// Looks a service up.
    pub fn get<T: Send + Sync + 'static>(&self, key: Key<T>) -> Option<Arc<T>> {
        // Walks the scope chain outward: the nearest provision of the name wins. A wrong-typed
        // service found on an inner scope does *not* fall through to an outer one — the inner
        // provision shadows the name completely, and half-shadowing would make "which service
        // answered" depend on the payload type.
        let mut scope = Some(Arc::clone(&self.scope));
        while let Some(current) = scope {
            if let Some(service) = current.top(key.name()) {
                return service.downcast::<T>().ok();
            }
            scope = current.parent.clone();
        }
        None
    }

    /// Looks a service up, or says which one is missing.
    ///
    /// The error names the key and its type, because the usual cause is a plugin whose declaration
    /// and whose requirement disagree — and that disagreement has to be readable rather than
    /// mysterious.
    pub fn require<T: Send + Sync + 'static>(&self, key: Key<T>) -> Result<Arc<T>, MissingService> {
        self.get(key).ok_or(MissingService { key: key.name(), expected: key.type_name() })
    }

    /// Whether a service is provided.
    pub fn has(&self, key: ServiceKey) -> bool {
        let mut scope = Some(Arc::clone(&self.scope));
        while let Some(current) = scope {
            if current.holds(key) {
                return true;
            }
            scope = current.parent.clone();
        }
        false
    }

    /// Every service visible from this scope, by name.
    ///
    /// A shadowed name appears once: the list answers "what can be looked up from here", not
    /// "what provisions exist" — the latter is each scope's own business and nobody else's.
    pub fn services(&self) -> Vec<ServiceKey> {
        let mut names: Vec<ServiceKey> = Vec::new();
        let mut scope = Some(Arc::clone(&self.scope));
        while let Some(current) = scope {
            names.extend(current.services.lock().unwrap().keys().copied());
            scope = current.parent.clone();
        }
        names.sort_unstable();
        names.dedup();
        names
    }

    /// Registers a contribution and its inverse.
    ///
    /// `install` returns the undo. The scope keeps it, disposes it when the scope is disposed, and
    /// disposes the newest first — because contributions are usually layered, and unwinding a base
    /// before the thing built on top of it is how teardown turns into a crash.
    pub fn effect<F>(&self, install: F) -> Disposer
    where
        F: FnOnce() -> Box<dyn FnOnce() + Send + 'static>,
    {
        let undo = install();
        let disposer = Disposer::new(undo);
        self.scope.ledger.lock().unwrap().push(disposer.clone());
        disposer
    }

    /// Registers a contribution that is itself described by a disposer.
    ///
    /// Composing rather than reimplementing: a plugin that mounts something hands back its handle,
    /// and disposing the outer one disposes the inner one too.
    pub fn effect_with<F>(&self, install: F) -> Disposer
    where
        F: FnOnce() -> Disposer,
    {
        let inner_disposer = install();
        let disposer = Disposer::new(Box::new(move || inner_disposer.dispose()));
        self.scope.ledger.lock().unwrap().push(disposer.clone());
        disposer
    }

    /// Subscribes to service changes.
    pub fn on_change<F>(&self, listener: F) -> Disposer
    where
        F: Fn(&ServiceChange) + Send + Sync + 'static,
    {
        let listener: Arc<dyn Fn(&ServiceChange) + Send + Sync> = Arc::new(listener);
        self.inner.listeners.lock().unwrap().push(Arc::clone(&listener));
        let weak: Weak<Inner> = Arc::downgrade(&self.inner);
        let disposer = Disposer::new(Box::new(move || {
            if let Some(inner) = weak.upgrade() {
                // Identity comparison, not equality: two listeners with the same body are two
                // registrations, and removing both when one is unsubscribed is how one plugin's
                // teardown takes out another plugin's listener.
                inner
                    .listeners
                    .lock()
                    .unwrap()
                    .retain(|existing| !Arc::ptr_eq(existing, &listener));
            }
        }));
        self.scope.ledger.lock().unwrap().push(disposer.clone());
        disposer
    }

    /// Mounts a plugin.
    ///
    /// It runs as soon as the services it declared exist — immediately, if they already do. The
    /// handle reports where it ended up, and unmounts it.
    pub fn mount(&self, plugin: Box<dyn Plugin>) -> Mounted {
        let name = plugin.name().to_string();
        let needs = plugin.needs();
        // The plugin's handle: its own scope (the ledger that unmounting unwinds), but services
        // provided through it land on the scope being mounted *on* — see `provide_to`.
        let scope = Context {
            inner: Arc::clone(&self.inner),
            scope: Arc::new(Scope {
                id: self.inner.next_id.fetch_add(1, Ordering::Relaxed),
                parent: Some(Arc::clone(&self.scope)),
                ledger: Mutex::new(Vec::new()),
                services: Mutex::new(BTreeMap::new()),
                owner: Some(name.clone()),
            }),
            events: Arc::clone(&self.events),
            provide_to: Arc::clone(&self.scope),
        };
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        self.inner.plugins.lock().unwrap().push(PluginEntry {
            id,
            mounted_on: self.scope.id,
            name,
            needs,
            plugin: Arc::from(plugin),
            scope,
            state: PluginState::Pending,
        });
        self.inner.dirty.store(true, Ordering::SeqCst);
        reconcile(&self.inner);
        Mounted { id, context: self.clone() }
    }

    /// Where the plugins mounted **on this context** are.
    ///
    /// Scoped rather than tree-wide: a plugin's own scope has nothing mounted on it, and reporting
    /// the whole tree from every handle would make "where is this plugin" unanswerable.
    pub fn plugin_states(&self) -> Vec<(String, PluginState, Vec<ServiceKey>)> {
        let mine = self.scope.id;
        self.inner
            .plugins
            .lock()
            .unwrap()
            .iter()
            .filter(|entry| entry.mounted_on == mine)
            .map(|entry| (entry.name.clone(), entry.state, entry.needs.clone()))
            .collect()
    }

    /// The plugins still waiting for something, and what they are waiting for.
    ///
    /// Recomputed from the current state rather than read from the log, so a plugin that was pending
    /// and later activated leaves no stale "pending" behind: what is pending *now* is a fact about
    /// the machine, what happened earlier is history.
    pub fn pending(&self) -> Vec<Diagnostic> {
        let mine = self.scope.id;
        self.inner
            .plugins
            .lock()
            .unwrap()
            .iter()
            .filter(|entry| entry.mounted_on == mine && entry.state == PluginState::Pending)
            .map(|entry| Diagnostic::Pending {
                plugin: entry.name.clone(),
                missing: entry
                    .needs
                    .iter()
                    .copied()
                    .filter(|key| !entry.scope.has(key))
                    .collect(),
            })
            .collect()
    }

    /// Unmounts every plugin and unwinds everything this scope contributed.
    ///
    /// Plugins first — each unwinding its own contributions newest-first — then this scope's own
    /// ledger. A plugin's teardown may use a service the scope provided, so this order is not
    /// tidiness: it is the only order in which that teardown can still run.
    pub fn dispose(&self) {
        let mine = self.scope.id;
        let entries: Vec<PluginEntry> = {
            let mut plugins = self.inner.plugins.lock().unwrap();
            // Only what was mounted *here*. A plugin is applied on its own scope, so a scope-wide
            // "take everything" would let one plugin's teardown unmount the whole composition.
            let (mine_entries, others): (Vec<PluginEntry>, Vec<PluginEntry>) =
                std::mem::take(&mut *plugins).into_iter().partition(|e| e.mounted_on == mine);
            *plugins = others;
            mine_entries
        };
        for entry in entries.into_iter().rev() {
            entry.scope.dispose();
        }
        let ledger: Vec<Disposer> = {
            let mut ledger = self.scope.ledger.lock().unwrap();
            std::mem::take(&mut *ledger)
        };
        for disposer in ledger.into_iter().rev() {
            disposer.dispose();
        }
    }

    /// Everything worth explaining about the composition, faults included.
    pub fn diagnostics(&self) -> Vec<Diagnostic> {
        self.inner.diagnostics.lock().unwrap().clone()
    }

    /// The diagnostics that are faults, as opposed to notes.
    pub fn faults(&self) -> Vec<Diagnostic> {
        self.diagnostics().into_iter().filter(Diagnostic::is_fault).collect()
    }

    /// Appends a disposer to this scope's ledger. The one place a contribution is recorded, so
    /// services, effects and event listeners all unwind through the same bookkeeping.
    fn push_effect(&self, disposer: Disposer) {
        self.scope.ledger.lock().unwrap().push(disposer);
    }

    fn push_diagnostic(&self, diagnostic: Diagnostic) {
        self.inner.diagnostics.lock().unwrap().push(diagnostic);
    }

    fn announce(&self, change: ServiceChange) {
        let listeners: Vec<Arc<dyn Fn(&ServiceChange) + Send + Sync>> =
            self.inner.listeners.lock().unwrap().clone();
        // Called with no lock held: a listener that provides a service would otherwise deadlock
        // against the very map it is trying to change.
        for listener in listeners {
            listener(&change);
        }
    }
}

/// Runs the activation loop, at the outermost call only.
///
/// Nested calls are not lost: they set the dirty flag, and the loop that is already running sees it
/// and goes round again. That is what lets a plugin's `apply` provide a service without the kernel
/// re-entering itself in the middle of a plugin list it is walking.
fn reconcile(inner: &Arc<Inner>) {
    if inner.reconciling.swap(true, Ordering::SeqCst) {
        inner.dirty.store(true, Ordering::SeqCst);
        return;
    }
    loop {
        inner.dirty.store(false, Ordering::SeqCst);
        reconcile_pass(inner);
        if !inner.dirty.load(Ordering::SeqCst) {
            break;
        }
    }
    inner.reconciling.store(false, Ordering::SeqCst);
}

fn reconcile_pass(inner: &Arc<Inner>) {
    loop {
        let mut to_activate: Vec<(u64, Arc<dyn Plugin>, Context)> = Vec::new();
        let mut to_deactivate: Vec<(String, Context, Vec<ServiceKey>)> = Vec::new();
        {
            let mut plugins = inner.plugins.lock().unwrap();
            for entry in plugins.iter_mut() {
                // Visibility is per plugin scope: each plugin sees its own scope's chain, so a
                // service provided in a sibling subtree is invisible — which is what makes scopes
                // isolating rather than merely labelled.
                let missing: Vec<ServiceKey> = entry
                    .needs
                    .iter()
                    .copied()
                    .filter(|key| !entry.scope.has(key))
                    .collect();
                match entry.state {
                    // Pending and Deactivated both run as soon as their services are there: a plugin
                    // that stopped because a provider went away is not broken, it is waiting.
                    PluginState::Pending | PluginState::Deactivated if missing.is_empty() => {
                        entry.state = PluginState::Active;
                        to_activate.push((entry.id, Arc::clone(&entry.plugin), entry.scope.clone()));
                    }
                    PluginState::Active if !missing.is_empty() => {
                        entry.state = PluginState::Deactivated;
                        to_deactivate.push((entry.name.clone(), entry.scope.clone(), missing));
                    }
                    _ => {}
                }
            }
        }

        for (name, scope, missing) in &to_deactivate {
            // Unwinding is what makes deactivation different from pausing.
            scope.dispose();
            inner_push(inner, Diagnostic::Deactivated { plugin: name.clone(), missing: missing.clone() });
        }
        if to_activate.is_empty() {
            return;
        }
        for (id, plugin, scope) in to_activate {
            let name = scope.owner().unwrap_or("anonymous").to_string();
            if let Err(reason) = plugin.apply(&scope) {
                // A plugin that failed contributed nothing usable, so whatever it managed to
                // contribute before failing is unwound rather than left half-installed.
                scope.dispose();
                inner_push(inner, Diagnostic::Failed { plugin: name, reason });
                if let Some(entry) = inner.plugins.lock().unwrap().iter_mut().find(|e| e.id == id) {
                    entry.state = PluginState::Failed;
                }
            }
        }
        // Applying may have provided services, so go round again until nothing changes.
    }
}

fn inner_push(inner: &Arc<Inner>, diagnostic: Diagnostic) {
    inner.diagnostics.lock().unwrap().push(diagnostic);
}

/// A handle to a mounted plugin.
pub struct Mounted {
    id: u64,
    context: Context,
}

impl Mounted {
    /// The plugin's name.
    pub fn name(&self) -> String {
        self.context
            .inner
            .plugins
            .lock()
            .unwrap()
            .iter()
            .find(|entry| entry.id == self.id)
            .map(|entry| entry.name.clone())
            .unwrap_or_else(|| "unmounted".to_string())
    }

    /// Where it is now.
    pub fn state(&self) -> PluginState {
        self.context
            .inner
            .plugins
            .lock()
            .unwrap()
            .iter()
            .find(|entry| entry.id == self.id)
            .map(|entry| entry.state)
            .unwrap_or(PluginState::Deactivated)
    }

    /// A second handle onto the same mount.
    ///
    /// For holders that keep the composition alive across a re-composition: both handles see the
    /// same mount, and whichever disposes first unmounts it (the second is a no-op — the same
    /// idempotence the ledger relies on).
    pub fn share(&self) -> Mounted {
        Mounted { id: self.id, context: self.context.clone() }
    }

    /// Unmounts it: its contributions unwind in reverse order, and it stops being consulted.
    pub fn dispose(&self) {
        let entry = {
            let mut plugins = self.context.inner.plugins.lock().unwrap();
            match plugins.iter().position(|entry| entry.id == self.id) {
                Some(position) => plugins.remove(position),
                None => return,
            }
        };
        entry.scope.dispose();
    }

    /// Whether it is still mounted.
    pub fn is_mounted(&self) -> bool {
        self.context
            .inner
            .plugins
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry.id == self.id)
    }
}

impl std::fmt::Debug for Mounted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Mounted({} {:?})", self.name(), self.state())
    }
}
