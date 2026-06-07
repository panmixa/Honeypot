async function handleFormSubmit(event) {
  event.preventDefault();
  const form = event.target;
  const action = form.action;
  const method = form.method.toUpperCase();

  const formData = new FormData(form);
  const body = new URLSearchParams(formData);

  try {
    const response = await fetch(action, {
      method,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body
    });

    const text = await response.text();

    const resultDiv = document.getElementById('result') || createResultDiv();
    resultDiv.innerHTML = text;
  } catch (err) {
    alert('Request failed: ' + err.message);
  }
}

function createResultDiv() {
  const div = document.createElement('div');
  div.id = 'result';
  div.style.marginTop = '20px';
  div.style.borderTop = '1px solid #ccc';
  div.style.paddingTop = '10px';
  document.body.appendChild(div);
  return div;
}

document.addEventListener('DOMContentLoaded', () => {
  const loginForm = document.getElementById('loginForm');
  const searchForm = document.getElementById('searchForm');

  if (loginForm) {
    loginForm.addEventListener('submit', handleFormSubmit);
  }
  if (searchForm) {
    searchForm.addEventListener('submit', handleFormSubmit);
  }
});
