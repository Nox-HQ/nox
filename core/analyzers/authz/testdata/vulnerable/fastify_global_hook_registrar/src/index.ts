import Fastify from 'fastify'
import { authenticate } from './middleware/auth'
import { registerLeaseRoutes } from './routes/leases'
import { registerUnitRoutes } from './routes/units'

const app = Fastify()

app.addHook('onRequest', async (req, reply) => {
  if (req.routerPath?.startsWith('/api/') && req.routerPath !== '/api/auth/login') {
    await authenticate(req, reply)
  }
})

registerLeaseRoutes(app)
registerUnitRoutes(app)
app.listen({ port: 3000 })
