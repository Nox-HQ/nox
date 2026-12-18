const router = require('express').Router();
const { requireAuth } = require('./auth');
const { validateTenantAndLog } = require('./access');
const Lease = require('./models/lease');

router.use(requireAuth);

router.post('/leases/:leaseId/move-out', async (req, res) => {
  const lease = await Lease.findById(req.params.leaseId);
  if (!lease) return res.sendStatus(404);
  await validateTenantAndLog(req.user.id, lease);
  res.json(lease);
});

module.exports = router;
