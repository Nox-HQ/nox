const express = require('express');
const { requireAuth } = require('./middleware/auth');
const { registerOrderRoutes } = require('./routes/orders');

const app = express();
// Registered before the authentication is installed: Express runs middleware
// in registration order, so these routes are public.
registerOrderRoutes(app);
app.use(requireAuth);
app.listen(3000);
