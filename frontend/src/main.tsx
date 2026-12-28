import React from 'react';
import ReactDOM from 'react-dom/client';
import { App } from './App';
import { applyTextSize } from '@/hooks/useTextSize';
import './index.css';

applyTextSize();

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
