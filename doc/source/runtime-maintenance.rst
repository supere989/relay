Runtime security maintenance
============================

This downstream work integrates upstream Relay 1.14.0 and subsequent patches
through main commit ``51f049c9e077d3ab45f9675ecedbeaa1c5b9b872`` as checked
on December 30, 2026. Its Dovecot 2.4 configuration carries the deployed Lua
notification hook and upstream disabled-username checks. The existing EL10 branch
``f6e7d162f9697733d23a941200de00b9ee6df18b`` is preserved. Its platform intent
is carried explicitly; its unverified stock ``dovecot-lua`` dependency, old
plugin release and catch-all DNF fallback are not reused.

Ownership and analysis map
--------------------------

.. mermaid::

   flowchart LR
     A[Primary upstream disclosures and releases] --> B[Read-only intake facts]
     C[Signed source and binary evidence] --> D[Versioned runtime lock]
     B --> E[Offline security checker]
     D --> E
     E --> F[Private candidate source and target diff]
     F --> G[Exact isolated build]
     G --> H[Offline authentication and notification tests]
     H --> I[Explicit promotion review]

The lock owns profiles, exact package identities, source/binary digest linkage,
required modules, authentication/configuration contracts and promotion gaps.
The linked ``dovecot-el10-plugins`` build owns module/runtime provenance and its
actual test receipts. One repository must not independently choose a different
"latest" native runtime for the same profile.

The checker returns separate fixed, not-applicable, affected and unknown states.
It distinguishes source inspection from an exact signed binary relationship,
rejects stale/failed discovery and does not infer fixes from an old version
string. The complete 25-CVE August 2026 disclosure is inventoried: missing
dispositions remain unknown instead of disappearing behind a vendor advisory's
smaller package subset. Debian's upstream Dovecot pin is unchanged and its
current security coverage remains an explicit separate gap.

Observe uses the existing CI log/artifact surface: counts, release drift,
source/profile mismatches and gate outcomes are in the JSON audit report and
Actions summary. The intake ledger retains failed/unknown fetches. The build
ledger retains preparation, build and runtime failures. This map binds those
surfaces to the deployment guard. No probabilistic route is introduced;
distribution instrumentation is not applicable.

Candidate boundaries
--------------------

The live runtime uses chatmaild 0.2 dictionary authentication. Relay 1.14.0 uses
chatmaild 0.3 with Lua/HTTP authentication. A passing legacy notification test
does not qualify the newer authentication/provisioning contract. Both profiles
are distinct, and full EL10 deployment refuses before any pyinfra mutation
until its package, startup, SELinux, auth, notification, metadata, archive and
rollback contracts are qualified. Direct Dovecot stage calls have the same
preflight. Debian ``policy-rc.d`` is never presented as EL10 service suppression.

The current Alma security NVR plus rebuilt Lua addon is an intermediate
compatibility/remediation candidate. It is not proof that all current upstream
vulnerabilities are fixed. The required full-parity path is a coherent upstream
Dovecot/Pigeonhole 2.4.5 runtime with matching Lua support and a version-specific
relay configuration, separate from Alma's old module directory and service.
That path also needs the explicit 2.4.5 storage format setting and tested
mail-state transition; a changed version label alone is insufficient.

Faster intake without unattended production replacement
-------------------------------------------------------

``python3 -m cmdeploy.runtime_intake`` refreshes authoritative release/disclosure
facts and never edits a pin. ``cmdeploy-runtime-audit --gate`` reports the current security
matrix and unresolved promotion contracts. Fetch failures become unknown, never
fresh success. A new disclosure is added to the inventory automatically, but
requires a source/binary/applicability disposition before promotion.

The linked native build workflow obtains structured Alma core and Pigeonhole
RPM facts, verifies common epoch/version/release/architecture/source-RPM identity,
and generates a private candidate workspace, target diff and hashed source
context. It builds and runs real offline LMTP/Lua tests. Same-branch vendor
updates can be evaluated without editing the main checkout; a 2.4 branch change
is refused until the runtime migration path is explicitly selected and tested.
Detected, built, tested and promotable are distinct states.

The selected full-runtime path additionally uses the linked native repository's
``runtime24.yml`` workflow. It discovers official stable 2.4 point releases,
verifies the pinned primary signer, builds a coherent core/Pigeonhole/Lua pair,
and runs native plus real IMAP/LMTP/Lua HTTP authentication, metadata/notifier and
storage-transition tests. The source profile can advance independently of the
reviewed configuration/storage policy; an unsupported branch or changed key
requires review. Isolated evidence records the exact upstream ``relay_oid``
with the pinned hashes of the downstream integration sources. The production
artifact needs separate linkage to the reviewed combined tree. The receipt
checker rejects missing revisions and source hashes.

The ``upstream-2.4.5-alma10-x86_64`` lock profile consumes the frozen 43-CVE source
disposition file from the native repository. Audit options ``--build-manifest``,
``--runtime-rpm`` and ``--regression`` verify exact source, binary and runtime
receipt linkage. Source dispositions alone cannot qualify an artifact. A
security-qualified local candidate may remain unsigned, unpromoted and blocked
for full EL10 deployment; those are separate, visible outcomes.

For a signed candidate, provide ``--release-key`` with the public release key.
The audit checks its full primary fingerprint against the profile before
verifying a snapshot of the RPM with ``rpmkeys`` in a temporary trust database.
The signature and package digests must verify. A manifest flag alone provides
no release trust.

Provide the four independently reviewed staging receipts as repeated
``--promotion-receipt CHECK=FILE`` options. The check names are
``el10_deployment``, ``push_delivery``, ``legacy_updater`` and
``storage_rollback``. Each JSON receipt contains ``schema_version`` 1, the
``check`` name, ``profile``, exact ``staging_target`` hostname, UTC
``checked_at`` timestamp, signed ``rpm_sha256``, ``manifest_sha256``,
``relay_revision`` for the combined deployed Relay tree and observed
``contracts``. The report records missing, invalid, unreviewed and verified
checks separately. Pin each reviewed file under ``promotion.receipt_sha256``.
The push receipt must exercise the complete staging SMTP-to-notification path.
Record ``mobile_device_confirmed`` separately. An explicit operator waiver in
``promotion.mobile_device_waived`` leaves the mobile result false.

Production approval binds the signed RPM, build manifest, native regression,
trusted release identity and reviewed staging receipts to the target. Pass the
exact hostname with ``--production-target`` for the final preflight. The audit
prints the qualification outcome and schedules no installation.

The optional ``scripts/runtime24-rollback-rehearsal.py`` extends the pinned
native lab in its disconnected EL10 container. It exercises two synthetic
accounts, each with an INBOX and Archive folder. Post-cutover operations
include LMTP and IMAP delivery, flag changes and expunges that leave
interior and trailing UID gaps.

The replay preflights the complete inventory and UID metadata before it writes
to the recovery copy. Each append must acknowledge the expected UID. Temporary
messages advance UID allocation across known gaps and targeted UID EXPUNGE
removes them without expunging retained messages flagged for deletion. Exact
UIDVALIDITY, UIDNEXT, flags, timestamps and message bytes are verified after
replay and after a legacy Dovecot restart. The original pre-write snapshot and
candidate data are checked for changes.

The receipt records message and mailbox counts, discarded UIDs, flag changes,
and a replay whose append succeeded but lost its acknowledgement. Reuse of
that partial copy fails preflight. The rehearsal creates a fresh recovery
copy for the successful run. The audit exposes this bounded synthetic evidence
separately. Production restore still requires evidence for the deployed
storage and mailbox workload. The rehearsal refuses account or folder
topology changes and oversized fixtures.

CI publishes artifacts and status only. It creates no production-consumable
release, performs no remote activation and sends no messages. This matters
because the deployed legacy updater consumes the historical plugin release
namespace and can install packages even while the core is versionlocked.

Draft pull requests skip CI jobs, including candidate artifact publication.
Marking a draft ready for review triggers normal checks; relay CI also targets
the maintained ``el10-support`` branch.

GitHub schedules run from the repository's default branch. Since this fork's
maintained ``el10-support`` branch is not its default branch, daily relay intake
also needs a separately reviewed default-branch workflow entry that checks out
an exact reviewed relay commit, or an approved isolated runner. Source PR
publication leaves that activation pending. See `GitHub's schedule rules
<https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule>`_.

The optional owner Drive archive has a separate identity, consent, capture and
verification boundary documented in :doc:`drive-archive`; runtime maintenance
does not activate it or change the existing shared GCS archive/pruning path.
