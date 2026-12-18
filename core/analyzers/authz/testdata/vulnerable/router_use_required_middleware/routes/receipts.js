const express = require('express');
const Receipt = require('../models/receipt');

const router = express.Router();
router.use(require('../middleware/auth'));

router.get('/:receiptId', async (req, res) => {
  const receipt = await Receipt.findById(req.params.receiptId); // expect: AUTHZ-001
  res.json(receipt);
});

module.exports = router;
