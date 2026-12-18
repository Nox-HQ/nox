import express from 'express';
import { requireSession } from './middleware/session';
import { orders } from './routes/orders';

const app = express();
app.use('/orders', requireSession, orders);
app.listen(3000);
