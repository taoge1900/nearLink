//! Loading code plugins: the mechanism, with the trust decision left where it belongs.
//!
//! ## Why there is no loader here, only a gate
//!
//! The blueprint's order is deliberate: **declarative first, controlled code plugins later**
//! (§4/§7). The declarative path is complete — layers, composition, bundles — and it covers
//! everything the product has needed so far. Code plugins are the step where a copied binary runs
//! inside the process, and the blueprint's answer to that is **signature verification plus a
//! sandbox**.
//!
//! Choosing a signature scheme is not an implementation detail a session should settle on its own:
//! it decides who can distribute plugins, how revocation works, and what a compromised key costs —
//! product and trust decisions, not code. So this module implements the part that is *not* a
//! decision:
//!
//! - **the gate**: a candidate plugin is refused unless a verifier accepts it, and
//! - **the default verifier**: one that refuses everything, so a build with no signature scheme
//!   configured cannot load code plugins *at all* — fail closed, not fail open.
//!
//! Plugging in a real scheme is then one implementation of [`PluginVerifier`] and one line where the
//! loader is constructed. Until that decision is made, this file's default keeps the door shut and
//! says so — which is the honest state of a mechanism whose policy is unset.
//!
//! ## What a code plugin would have to satisfy, when it exists
//!
//! All three, and the third is why the ABI was shaped the way it was:
//!
//! 1. **A signature over the artifact**, checked by a verifier that the deployment configured.
//! 2. **The sandbox**, which for a punch technique is already structural: `PunchSocket`'s allow-list,
//!    no filesystem handles, no way to mark a link established. A plugin that misbehaves can waste an
//!    attempt; it cannot reach a peer wrongly.
//! 3. **The same ABI as a built-in**, so a loaded technique is indistinguishable from `udp-punch` in
//!    the registry's records — which is what keeps "retire what stopped working" honest about
//!    community plugins.

use std::path::{Path, PathBuf};

/// Whether a candidate artifact is trusted to run in this process.
///
/// The interface is one method on purpose: everything a scheme needs (keys, thresholds, revocation
/// lists) is the implementation's business, and an interface with more surface would be a place for
/// the loader to grow opinions about trust.
pub trait PluginVerifier: Send + Sync {
    /// Whether this artifact may be loaded.
    ///
    /// Returning `Err` and returning `Ok(false)` are both refusals; the difference is that the error
    /// carries a reason worth showing whoever asked.
    fn verify(&self, artifact: &Path, signature: &[u8]) -> Result<bool, String>;

    /// A short description of the scheme, for diagnostics. "No scheme configured" is expected to be
    /// the answer on a build that has not chosen one.
    fn describe(&self) -> String;

    /// Whether this verifier could accept *anything at all*.
    ///
    /// Asked of the verifier rather than probed with a dummy artifact, and the distinction matters:
    /// a probe can only show that the verifier refused *that* probe, which is not the question. The
    /// question is "is code-plugin loading possible on this build", and only the scheme knows.
    ///
    /// A self-report is acceptable here precisely because the verifier is on the **trusted** side of
    /// the boundary — it is this build's own code, configured by the deployment, not an artifact
    /// under test. A scheme that could lie about this would already be able to accept anything.
    fn is_configured(&self) -> bool {
        // Default: a scheme has to say it is configured. The default refusing everything is what
        // makes "we have not decided yet" the safe state rather than the convenient one.
        false
    }
}

/// The verifier a build has until someone chooses a scheme: it refuses everything.
///
/// Fail closed. A loader with no verifier that loaded anyway would make "we have not decided on
/// signatures yet" indistinguishable from "signatures are not checked" — and the second is how a
/// downloaded file becomes code in the user's session.
pub struct RefuseAll;

impl PluginVerifier for RefuseAll {
    fn verify(&self, _artifact: &Path, _signature: &[u8]) -> Result<bool, String> {
        Err(
            "this build has no plugin signature scheme configured, so no code plugin can be \
             loaded; declarative adaptations (layers, composition, bundles) are unaffected"
                .to_string(),
        )
    }

    fn describe(&self) -> String {
        "no signature scheme configured (refuses everything, by design)".to_string()
    }

    // `is_configured` keeps the default — `false` — which is exactly what this verifier is.
}

/// Why a plugin was not loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// The verifier refused, or could not decide.
    Untrusted(String),
    /// The artifact is not where it was said to be, or is not readable.
    Unreadable(String),
    /// A plugin whose name is already mounted.
    Duplicate(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Untrusted(detail) => write!(f, "the plugin was not trusted: {detail}"),
            Self::Unreadable(detail) => write!(f, "the plugin artifact could not be read: {detail}"),
            Self::Duplicate(name) => write!(f, "a plugin named `{name}` is already mounted"),
        }
    }
}

impl std::error::Error for LoadError {}

/// A code plugin waiting to be loaded: where it is, and what vouches for it.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// A name for diagnostics and for the registry's records.
    pub name: String,
    /// The artifact.
    pub artifact: PathBuf,
    /// The detached signature, as the scheme's bytes.
    pub signature: Vec<u8>,
}

/// Checks a candidate against the deployment's verifier.
///
/// Deliberately *only* checks: this module has no `load`. Loading means holding an in-process
/// function pointer, and that step belongs with the scheme that makes it safe — writing the calling
/// convention and the sandbox binding before a scheme exists would be inventing the ABI's next
/// version from a place that cannot test it.
///
/// What the check does guarantee is the property that matters *now*: with the default verifier, no
/// candidate passes, so nothing can be loaded by accident or by a configuration mistake.
pub fn vet(candidate: &Candidate, verifier: &dyn PluginVerifier) -> Result<(), LoadError> {
    if !candidate.artifact.exists() {
        return Err(LoadError::Unreadable(format!(
            "{} does not exist",
            candidate.artifact.display()
        )));
    }
    match verifier.verify(&candidate.artifact, &candidate.signature) {
        Ok(true) => Ok(()),
        Ok(false) => Err(LoadError::Untrusted(format!(
            "{} rejected the artifact",
            verifier.describe()
        ))),
        Err(reason) => Err(LoadError::Untrusted(reason)),
    }
}

/// The state of code-plugin support in this build, for the diagnosis.
#[derive(Debug, Clone)]
pub struct PluginSupport {
    /// The configured scheme, in the verifier's own words.
    pub scheme: String,
    /// Whether anything could be loaded at all. `false` on every build until a scheme is chosen.
    pub can_load_code_plugins: bool,
}

/// Reports what this build's loader would accept, so "can I install a code plugin here" has an
/// answer a user (or a diagnosing agent) can read rather than infer from silence.
pub fn support(verifier: &dyn PluginVerifier) -> PluginSupport {
    PluginSupport {
        scheme: verifier.describe(),
        // The verifier's own answer to "could you accept anything" — see the method's note on why a
        // self-report is the right shape here and why probing is not.
        can_load_code_plugins: verifier.is_configured(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scheme that trusts anything with a non-empty signature — a stand-in for a real one, to
    /// prove the gate is a gate and not a decoration.
    struct TrustsAnyNonEmptySignature;

    impl PluginVerifier for TrustsAnyNonEmptySignature {
        fn verify(&self, _artifact: &Path, signature: &[u8]) -> Result<bool, String> {
            Ok(!signature.is_empty())
        }
        fn describe(&self) -> String {
            "test scheme: any non-empty signature".to_string()
        }
        fn is_configured(&self) -> bool {
            true
        }
    }

    fn candidate(name: &str, signature: &[u8]) -> Candidate {
        Candidate {
            name: name.to_string(),
            // The test binary exists, which is all `vet` checks about the artifact.
            artifact: std::env::current_exe().expect("a test binary has a path"),
            signature: signature.to_vec(),
        }
    }

    #[test]
    fn the_default_verifier_refuses_everything_and_says_why() {
        // The state of this build: no scheme chosen, so no code plugin loads. Fail closed.
        let err = vet(&candidate("community-punch", b"well-formed-looking"), &RefuseAll)
            .expect_err("the default refuses");
        assert!(matches!(err, LoadError::Untrusted(_)));
        assert!(
            err.to_string().contains("no plugin signature scheme configured"),
            "the refusal explains itself: {err}"
        );

        let support = support(&RefuseAll);
        assert!(!support.can_load_code_plugins);
        assert!(support.scheme.contains("no signature scheme configured"));
    }

    #[test]
    fn the_gate_actually_gates() {
        // With a scheme that accepts signatures, an unsigned artifact is still refused: the gate is
        // not "does a verifier exist" but "did this artifact satisfy it".
        let verifier = TrustsAnyNonEmptySignature;
        assert!(vet(&candidate("signed", b"signature"), &verifier).is_ok());
        assert!(matches!(
            vet(&candidate("unsigned", b""), &verifier),
            Err(LoadError::Untrusted(_))
        ));
        assert!(support(&verifier).can_load_code_plugins, "a scheme that accepts reports so");
    }

    #[test]
    fn a_missing_artifact_is_refused_before_any_verification() {
        let candidate = Candidate {
            name: "not-downloaded".to_string(),
            artifact: PathBuf::from("Z:/nowhere/plugin.dll"),
            signature: b"signature".to_vec(),
        };
        assert!(matches!(vet(&candidate, &TrustsAnyNonEmptySignature), Err(LoadError::Unreadable(_))));
    }
}
