const express = require('express');
const auth = require('../middleware/auth');
const Invoice = require('../models/invoice');

const router = express.Router();
router.use(auth);

router.get('/:invoiceId', async (req, res) => {
  const invoice = await Invoice.findById(req.params.invoiceId); // expect: AUTHZ-001
  res.json(invoice);
});

module.exports = router;
