import { FastifyInstance } from 'fastify'
import { logRequest } from './telemetry'
import { db } from './db'

// The hook hands the request to a logger, not to anything that authenticates:
// nothing says these routes are private.
export default async function catalogRoutes(app: FastifyInstance) {
  app.addHook('onRequest', async (request, reply) => {
    await logRequest(request, reply)
  })

  app.get('/catalog/:itemId', async (request) => {
    const { itemId } = request.params as { itemId: string }
    return db.item.findUnique({ where: { id: itemId } })
  })
}
