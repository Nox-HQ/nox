const router = require('express').Router();
const { requireAuth } = require('./auth');
const { auditAccess } = require('./audit');
const Lease = require('./models/lease');

router.use(requireAuth);

router.get('/leases/:leaseId', async (req, res) => {
  const lease = await Lease.findById(req.params.leaseId);
  const allowed = await auditAccess(req.user.id, lease);
  if (!allowed) return res.sendStatus(404);
  res.json(lease);
});

module.exports = router;
