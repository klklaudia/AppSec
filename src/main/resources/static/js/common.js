function csrfToken() {
    const m = document.cookie.match(/(?:^|; )XSRF-TOKEN=([^;]*)/);
    return m ? decodeURIComponent(m[1]) : '';
}

function captchaResponse() {
    const hidden = form.querySelector('input[name="altcha"]');
    return captchaPayload || (hidden ? hidden.value : '');
}

function resetCaptcha() {
    // The server accepts each challenge only once, so a new one is needed after every attempt.
    captchaPayload = '';
    if (typeof captchaWidget.reset === 'function') {
        captchaWidget.reset();
    }
}

// Messages are inserted with textContent only, so server data can never inject HTML.
function showResult(kind, message, errors) {
    result.className = kind;
    result.replaceChildren();
    const p = document.createElement('p');
    p.textContent = message;
    result.appendChild(p);
    if (errors && errors.length) {
        const ul = document.createElement('ul');
        errors.forEach(e => {
            const li = document.createElement('li');
            li.textContent = e;
            ul.appendChild(li);
        });
        result.appendChild(ul);
    }
}
