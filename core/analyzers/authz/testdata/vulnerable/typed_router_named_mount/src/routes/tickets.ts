import { Router } from 'express';
import { db } from '../db';

// The type annotation hides the declaration from a `name = Router()` reading;
// the routes registered on it still make it a router.
export const ticketsRouter: Router = Router();

ticketsRouter.get('/:ticketId', async (req, res) => {
  const ticket = await db.ticket.findUnique({ where: { id: req.params.ticketId } }); // expect: AUTHZ-001
  res.json(ticket);
});
