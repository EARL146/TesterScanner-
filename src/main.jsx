import React from 'react';
import ReactDOM from 'react-dom/client';
import { RouterProvider } from './lib/router';
import App from './App.jsx';
import './styles/testerscan.css';
import './styles/landing.css';
import './styles/workspace.css';
import './styles/intro.css';
import './styles/login.css';
import './styles/public-pages.css';

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <RouterProvider>
      <App />
    </RouterProvider>
  </React.StrictMode>
);
