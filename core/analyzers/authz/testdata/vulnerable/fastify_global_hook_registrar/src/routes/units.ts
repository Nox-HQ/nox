import { FastifyInstance } from 'fastify'
import { db } from '../db'

export const registerUnitRoutes = async (server: FastifyInstance): Promise<void> => {
  server.get('/api/units/:unitId', async (req) => {
    const { unitId } = req.params as { unitId: string }
    return db.unit.findUnique({ where: { id: unitId } }) // expect: AUTHZ-001
  })
}
