import Fastify from 'fastify'
import { authenticate } from './middleware/auth'
import { registerAuthRoutes } from './routes/auth'

const app = Fastify()

app.addHook('onRequest', async (req, reply) => {
  if (req.routerPath?.startsWith('/api/') && req.routerPath !== '/api/auth/login') {
    await authenticate(req, reply)
  }
})

registerAuthRoutes(app)
app.listen({ port: 3000 })
