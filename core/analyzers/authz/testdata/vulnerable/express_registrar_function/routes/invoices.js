const Invoice = require('../models/invoice');

const registerInvoiceRoutes = app => {
  app.get('/invoices/:invoiceId', async (req, res) => {
    res.json(await Invoice.findById(req.params.invoiceId)); // expect: AUTHZ-001
  });
};

module.exports = { registerInvoiceRoutes };
