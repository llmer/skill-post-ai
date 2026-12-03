# Support reply review fixture

This sample has separate draft and delivery flows. The model drafts a response to a support ticket. A separate server-side handler, represented by `deliverApprovedReply`, takes the authenticated actor ID and an approval ID. The model receives no delivery tool.

Both `tickets.findVisibleTo` and `approvals.claimFor` are adapter contracts. In the real application, the latter must atomically claim an unexpired approval for the actor, return the frozen recipient and body, and supply a stable ID for provider retries. The production authorization store and delivery provider are outside this fixture. The test uses a fake adapter.

```sh
node --test samples/agent-draft/reply.test.mjs
```
