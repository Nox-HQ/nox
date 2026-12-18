import { Router } from 'express';
import { db } from '../db';

export const orders = Router();

orders.get('/:orderId', async (req, res) => {
  const order = await db.order.findUnique({ where: { id: req.params.orderId } }); // expect: AUTHZ-001
  res.json(order);
});
