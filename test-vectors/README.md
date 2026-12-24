# Recorded samples

Each folder holds requests and replies that went through the real handlers of
`ck-cingulate`, with made-up names and ids. Its own `README.md` lists the cases and
names the contract they belong to; `SHA256SUMS` has the checksum of every file.

**Replies.** On the wire, a successful reply is an object with one member: the handler's
answer under `result`. Many folders record only the handler's answer, for example under
`reply`; others record the whole object. So look for `result` before you compare a live
reply with a sample. A refusal never comes under `result`: it arrives as the call's error,
`{code, message}`, and the samples show it under `error` or as a file with `refusal` in
its name.

**Versions.** A git tag such as `served-time-v1.1` fixes the exact bytes of one folder.
On `main` a folder can move on after its tag, so pin the tag and not the folder.
