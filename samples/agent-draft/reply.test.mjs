import assert from 'node:assert/strict';
import { test } from 'node:test';
import { deliverApprovedReply, draftReply } from './reply.mjs';

test('drafting scopes ticket retrieval to the actor and returns a draft', async () => {
  const result = await draftReply({ actorId: 'reader-a', ticketId: 'ticket-a' }, {
    tickets: { findVisibleTo(actorId, ticketId) {
      assert.equal(actorId, 'reader-a');
      assert.equal(ticketId, 'ticket-a');
      return { id: ticketId, body: 'Synthetic support request' };
    } },
    model: { draft: () => ({ reply: 'Synthetic draft', recipient: 'unused@example.test' }) },
  });
  assert.deepEqual(result, { ticketId: 'ticket-a', text: 'Synthetic draft' });
});

test('a denied ticket lookup stops drafting before the model call', async () => {
  const result = await draftReply({ actorId: 'reader-b', ticketId: 'ticket-a' }, {
    tickets: { findVisibleTo: () => null },
    model: { draft: () => assert.fail('The model was called for an inaccessible ticket') },
  });
  assert.equal(result, null);
});

test('delivery uses the claimed approval and denies wrong actors and replays', async () => {
  const approval = { id: 'approval-a', recipient: 'recipient@example.test', body: 'Approved text' };
  const sent = [];
  let available = true;
  const adapters = {
    approvals: { claimFor(actorId, approvalId) {
      if (!available || actorId !== 'reader-a' || approvalId !== approval.id) return null;
      available = false;
      return approval;
    } },
    delivery: { send: (message) => sent.push(message) },
  };
  assert.equal(await deliverApprovedReply({ actorId: 'reader-b', approvalId: approval.id }, adapters), false);
  assert.equal(await deliverApprovedReply({ actorId: 'reader-a', approvalId: approval.id }, adapters), true);
  assert.equal(await deliverApprovedReply({ actorId: 'reader-a', approvalId: approval.id }, adapters), false);
  assert.deepEqual(sent, [{ recipient: approval.recipient, body: approval.body, idempotencyKey: approval.id }]);
});
