import React from 'react';
import ReactDOM from 'react-dom/client';
import { RouterProvider } from './lib/router';
import { isChristmas } from './lib/christmas';
import App from './App.jsx';
import './styles/testerscan.css';
import './styles/landing.css';
import './styles/workspace.css';
import './styles/intro.css';
import './styles/login.css';
import './styles/public-pages.css';
import './styles/christmas.css';

const root = document.getElementById('root');
root.classList.toggle('is-christmas', isChristmas);

ReactDOM.createRoot(root).render(
  <React.StrictMode>
    <RouterProvider>
      <App />
    </RouterProvider>
  </React.StrictMode>
);
