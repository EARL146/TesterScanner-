import React from 'react';
import ReactDOM from 'react-dom/client';
import { RouterProvider } from './lib/router';
import { christmasOffer, isChristmas, newYear, watchCalendar } from './lib/christmas';
import App from './App.jsx';
import './styles/testerscan.css';
import './styles/landing.css';
import './styles/workspace.css';
import './styles/intro.css';
import './styles/login.css';
import './styles/public-pages.css';
import './styles/christmas.css';
import './styles/new-year.css';

const root = document.getElementById('root');
const app = ReactDOM.createRoot(root);
function render() {
  root.classList.toggle('is-christmas', isChristmas);
  root.classList.toggle('has-christmas-offer', christmasOffer);
  root.classList.toggle('is-new-year', Boolean(newYear));
  app.render(
    <React.StrictMode>
      <RouterProvider>
        <App />
      </RouterProvider>
    </React.StrictMode>
  );
}
render();
const stopCalendar = watchCalendar(render);
if (import.meta.hot) import.meta.hot.dispose(stopCalendar);
