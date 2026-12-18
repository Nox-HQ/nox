import { Router } from 'express';
import { AppDataSource } from '../data-source';
import { PaymentAccount } from '../entities';
import { requireAuth } from '../middleware/auth';

const router = Router();
router.use(requireAuth);

router.get('/payment-accounts/:acctId', async (req, res) => {
  const acct = await AppDataSource.getRepository(PaymentAccount).findOne({ where: { id: req.params.acctId } }); // expect: AUTHZ-001
  res.json(acct);
});

export default router;
