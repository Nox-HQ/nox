import express from 'express';
import { requireSession } from './middleware/session';
import { ticketsRouter } from './routes/tickets';

const app = express();
app.use('/tickets', requireSession, ticketsRouter);
app.listen(3000);
