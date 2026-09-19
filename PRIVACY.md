# Privacy

**We will never sell, rent, or share your personal data.** Our business model is providing a
good service, not trading in data.

*NearLink's eyes see network bytes, never user secrets.*

## The principle: data flows like water

Session content is water — it stays where it falls, on the two machines that are talking. Network
statistics are vapour: they may rise, but they must arrive **irreversible and unlinkable**.
The cloud is a weather station: it studies patterns, it does not store raindrops.

What we accumulate is **knowledge** (an anonymised model of how networks misbehave), never
**memory** (raw logs of who connected to whom).

## What we collect, and what we refuse to

| Category | 🟢 Collected | 🔴 Never touched |
|---|---|---|
| **Network** | Anonymised fingerprints; success/failure outcomes and error codes; link duration (not content); round-trip time, loss, jitter | Internal IP addresses (network ranges instead); public IPs linked to behaviour; unhashed MAC addresses; **any cleartext traffic content** |
| **Device** | OS type and version; CPU architecture; city-level location (node scheduling) | Serial numbers or hardware UUIDs; installed-software inventory; filesystem structure or file names |
| **Usage** | Feature frequencies; crash reports (stack traces, anonymised) | **Any keystroke, any screen content or recording, transmitted file contents, chat history** |
| **Identity** | An anonymous UUID; subscription status | Real name; email (except where required for a notice); phone number; third-party account identifiers |

Every field in the left column exists because it is needed to *make a connection work faster or
more reliably*. There is no "collect it now, find a use later" category — a field with no stated
purpose is not collected.

## Where each kind of data lives

| Data | Where it lives | Why |
|---|---|---|
| Session content (screen, keys, files) | **Only on the two connected devices.** Never uploaded, never stored by us. | It is the user's, and it is the whole point that it stays theirs. |
| Live path state (RTT, loss, jitter) | In memory only, for the duration of the link | Needed to adapt compression and retransmission in real time |
| Anonymised network fingerprints | Analysed in aggregate; stored in time-series form | Predicting which punching strategy works on which network |
| Connection outcomes (time, duration, reason for failure) | Anonymised cold storage | Product analysis and reliability work |

## Anonymisation happens on the device, before anything leaves it

- IP `192.168.1.100` becomes the network `192.168.1.0/24`
- MAC addresses are hashed
- Devices are recorded as *vendor and model*, never as serial number
- Location is resolved to city level only

Fingerprint data and identity data are stored **separately**, so the analysis side can see
"UDP punching on this model of optical modem is unreliable" without being able to see whose modem
it was.

## Your controls

- **Data dashboard.** One page in settings shows what was collected in the last 24 hours, by
  category, with the count and the purpose. One button downloads it; one button deletes it.
  **Deletion deletes.** A request that goes through a process but leaves the data in place is a
  lie, and it is treated as a defect.
- **Privacy mode.** One switch turns off all non-essential collection, disables any use of
  third-party relays (direct links only), and minimises logging. Turning it on does **not** cost
  you core functionality: you can still connect, control, and transfer files.
- **Audit.** We commission an annual third-party security review and publish the summary. The
  core protocol and client code are open to public review — not because we are being generous,
  but because a claim of cleanliness that cannot be checked is worth nothing.

## What is outside our control, stated plainly

- The signalling service necessarily sees the **candidate addresses of both ends** — that is
  intrinsic to introducing two peers to each other. It sees no traffic.
- Relayed links (used only when no direct path exists) are **encrypted end-to-end**; the relay
  forwards ciphertext it cannot read.
- NearLink will not modify your router, your optical modem, or your system routing. Where a
  device is misconfigured, NearLink may *explain* how to fix it, and will never log into that
  device on your behalf.

## Regulatory posture

We follow the GDPR and China's Personal Information Protection Law: a clear privacy policy, data
export on request, and deletion executed within 24 hours.

## Reporting a privacy problem

If you find behaviour that contradicts this document, that is a **bug of the highest severity**.
Report it via `SECURITY.md`. We would rather fix it than argue about it.
