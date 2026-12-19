const express = require('express');
const { requireAuth } = require('./middleware/auth');
const { registerOrderRoutes } = require('./routes/orders');
const { registerInvoiceRoutes } = require('./routes/invoices');

const app = express();
app.use(requireAuth);
registerOrderRoutes(app);
registerInvoiceRoutes(app);
app.listen(3000);
