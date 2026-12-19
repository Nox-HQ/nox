import { FastifyInstance } from 'fastify'
import { issueSession } from '../services/session'

export function registerAuthRoutes(app: FastifyInstance) {
  app.post('/api/auth/login', issueSession)
}
