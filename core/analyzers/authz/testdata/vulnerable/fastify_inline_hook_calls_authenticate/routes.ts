import { FastifyInstance } from 'fastify'
import { authenticate } from './auth'
import { db } from './db'

export default async function ticketRoutes(app: FastifyInstance) {
  app.addHook('onRequest', async (request, reply) => {
    await authenticate(request, reply)
  })

  app.get('/tickets/:ticketId', async (request, reply) => {
    const { ticketId } = request.params as { ticketId: string }
    const ticket = await db.ticket.findUnique({ where: { id: ticketId } }) // expect: AUTHZ-001
    return ticket
  })
}
