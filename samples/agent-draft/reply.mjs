export async function draftReply({ actorId, ticketId }, { tickets, model }) {
  const ticket = await tickets.findVisibleTo(actorId, ticketId);
  if (!ticket) return null;
  const output = await model.draft({ ticketText: ticket.body });
  if (typeof output?.reply !== 'string' || output.reply.length > 5_000) return null;
  return { ticketId: ticket.id, text: output.reply };
}

export async function deliverApprovedReply({ actorId, approvalId }, { approvals, delivery }) {
  const claimed = await approvals.claimFor(actorId, approvalId);
  if (!claimed) return false;
  await delivery.send({ recipient: claimed.recipient, body: claimed.body, idempotencyKey: claimed.id });
  return true;
}
