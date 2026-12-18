const express = require('express');
const Doc = require('../models/doc');

// Public documentation, served before authentication is installed.
const router = express.Router();
router.get('/:docId', async (req, res) => {
  res.json(await Doc.findById(req.params.docId));
});

// Takes the app but registers nothing on it: the routes above are on router.
function configureDocsCache(app) {
  app.set('docsCacheSeconds', 300);
}

module.exports = { router, configureDocsCache };
