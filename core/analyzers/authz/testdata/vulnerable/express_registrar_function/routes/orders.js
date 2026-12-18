const Order = require('../models/order');

function registerOrderRoutes(app) {
  app.get('/orders/:orderId', async (req, res) => {
    const order = await Order.findById(req.params.orderId); // expect: AUTHZ-001
    res.json(order);
  });
}

module.exports = { registerOrderRoutes };
