const router = require('express').Router();
const { requireAuth } = require('./auth');
const { logAudit } = require('./audit');
const Lease = require('./models/lease');

router.use(requireAuth);

router.post('/leases/:leaseId/move-out', async (req, res) => {
  const lease = await Lease.findById(req.params.leaseId); // expect: AUTHZ-001
  if (!lease) return res.sendStatus(404);
  lease.moveOutRequested = true;
  await lease.save();
  await logAudit({ userId: req.user.id, entityType: 'Lease', entityId: lease.id });
  res.json(lease);
});

module.exports = router;
