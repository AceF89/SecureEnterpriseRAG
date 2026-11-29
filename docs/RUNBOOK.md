# Incident runbook

## Kill switch: stop answer generation, keep search

Use it when the model or the generation path is suspected of leaking or misbehaving
(for example: a prompt-injection campaign, a provider incident, or wrong answers being
reported).

```bash
export SECURERAG_GENERATION_DISABLED=true   # then restart the service
```

Users get "Answer generation is temporarily disabled. Matching documents are listed",
with links to documents they are allowed to open. No text is generated and no content
is sent to the model provider.

## Suspected data leak

1. **Freeze evidence.** Copy the audit log and record its head hash (`checkpoint`)
   somewhere outside the service account.
2. **Verify the log.**

   ```bash
   SECURERAG_AUDIT_KEY=... securerag verify-audit audit.jsonl --anchor <published hash>
   ```

   A failure gives the first tampered record.
3. **Scope it.** Filter `query` events for the documents involved (`docs` field). Each
   record shows who asked (user), when, and which documents were used. Question text is
   stored only as a hash, so match it against suspected questions with the same
   function.
4. **Contain it.**
   - Revoke the user's groups in the directory; this applies on their next request.
   - Or enable the kill switch.
5. **Remediate.**
   - Fix the ACL or classification on the document.
   - Re-run `securerag attack --gate` before re-enabling generation.

## Poisoned or injected document reported

1. Look for the `quarantine` event, or check the document's trust tier and source.
2. Delete the document:
   - `service.delete(doc_id)` removes its chunks, vectors and cached answers, and
     destroys its data key;
   - `verify_deletion` must report `clean: true`.
3. Find other documents from the same uploader or source in the `ingest` events and
   review them.
4. Check `HubMonitor.hubs()` for chunks that rank first for unusually many questions.

## Erasure request (GDPR Article 17 / CCPA)

1. Delete each document holding the subject's data.
2. Record the `verify_deletion` report for each. Ciphertext remaining in backups is
   unreadable because its data key is destroyed (crypto-shredding).
3. The audit trail keeps the *fact* of deletion, never the content.

## Key compromise

1. Rotate the master key in the KMS.
2. Re-encrypt: read every document with the old key manager, then `put` it with the new
   one. Per-document data keys are regenerated.
3. Re-index, so vectors get new secret rotations.
4. Rotate the audit HMAC key, and publish the last checkpoint signed under the old key.
