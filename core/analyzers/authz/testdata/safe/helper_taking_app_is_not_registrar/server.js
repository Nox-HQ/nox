const express = require('express');
const { requireAuth } = require('./middleware/auth');
const { router: docs, configureDocsCache } = require('./routes/docs');

const app = express();
app.use('/docs', docs);
app.use(requireAuth);
configureDocsCache(app);
app.listen(3000);
