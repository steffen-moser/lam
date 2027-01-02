/*
 * This file is part of LDAP Account Manager.
 * Licensed under the GNU General Public License, version 2 or later.
 */

window.lam.utility.documentReady(function() {
	const preview = document.getElementById('passwordPreview');
	const form = preview.closest('form');
	const fields = '[name^="pwdPolicyMin"], [name^="pwdGen_"]';
	const description = document.getElementById('passwordPreviewDescription');
	const example = document.getElementById('passwordPreviewExample');
	const length = document.getElementById('passwordPreviewLength');
	const error = document.getElementById('passwordPreviewError');
	const entropy = document.getElementById('passwordPreviewEntropy');
	const choices = document.getElementById('passwordPreviewChoices');
	const warning = document.getElementById('passwordPreviewWarning');
	let timer;
	let request;

	async function loadExample() {
		// The profile form also contains credentials. Send only password settings.
		const data = new URLSearchParams();
		data.set('token', preview.dataset.token);
		data.set('profile', preview.dataset.profile);
		for (const field of form.querySelectorAll(fields)) {
			if ((field.type !== 'checkbox') || field.checked) {
				data.set(field.name, field.value);
			}
		}
		request = new AbortController();
		const signal = request.signal;
		try {
			const response = await fetch('confmain.php?passwordPreview', {method: 'POST', body: data, signal});
			const result = await response.json();
			if (signal.aborted) {
				return;
			}
			if (!response.ok) {
				description.textContent = '';
				error.textContent = result.error || preview.dataset.error;
				return;
			}
			description.textContent = result.description;
			example.textContent = result.example;
			length.textContent = result.length;
			entropy.textContent = result.entropy;
			choices.textContent = result.choices;
			warning.textContent = result.warning;
		}
		catch (e) {
			if (!signal.aborted) {
				description.textContent = '';
				error.textContent = preview.dataset.error;
			}
		}
	}

	function updatePreview(delay) {
		clearTimeout(timer);
		request?.abort();
		description.textContent = preview.dataset.loading;
		example.textContent = '';
		length.textContent = '';
		error.textContent = '';
		entropy.textContent = '';
		choices.textContent = '';
		warning.textContent = '';
		timer = setTimeout(loadExample, delay);
	}

	function settingsChanged(event) {
		const field = event.target;
		// Text fields also fire change on blur, even if we already showed the result.
		const eventType = field.matches('select, [type="checkbox"]') ? 'change' : 'input';
		if ((event.type === eventType) && field.matches(fields)) {
			updatePreview(300);
		}
	}
	form.addEventListener('input', settingsChanged);
	form.addEventListener('change', settingsChanged);
	document.getElementById('btn_refreshPasswordPreview').addEventListener('click', () => updatePreview(0));
	updatePreview(0);
});
