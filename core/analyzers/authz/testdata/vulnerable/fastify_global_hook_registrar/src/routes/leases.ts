import { FastifyInstance } from 'fastify'
import { AppDataSource } from '../data-source'
import { Lease } from '../entities'

export function registerLeaseRoutes(app: FastifyInstance) {
  const repo = AppDataSource.getRepository(Lease)

  app.post('/api/leases/:id/move-out-notice', async (req, reply) => {
    const { id } = req.params as any
    const lease = await repo.findOne({ where: { id } }) // expect: AUTHZ-001
    if (!lease) return reply.status(404).send({ error: 'Not found' })
    return { success: true }
  })
}
