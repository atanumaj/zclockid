// ==================== ZCLOCKID ENTERPRISE LICENSE CONTROLLER ====================
let stagedLicenseFile = null;
let lastLicenseStatus = null;

async function fetchLicenseStatus() {
    try {
        const res = await fetch(`${API_BASE}/license/status`, { headers: getAuthHeaders() });
        if (!res.ok) {
            console.warn("Failed to fetch license status:", res.status);
            return;
        }
        const data = await res.json();
        lastLicenseStatus = data;
        updateLicenseReadonlyUI(data);
        renderLicenseStatus(data);
        return data;
    } catch (err) {
        console.error("Error fetching license status:", err);
    }
}

function updateLicenseReadonlyUI(data) {
    if (!data) return;
    const banner = document.getElementById('license-readonly-banner');
    if (banner) {
        banner.replaceChildren();
        const cur = Number(data.current_users || 0).toLocaleString();
        const lim = data.is_unlimited ? 'Unlimited' : Number(data.effective_limit || data.max_users || 200).toLocaleString();

        if (data.readonly) {
            banner.className = 'p-3.5 rounded-xl border bg-rose-950/70 border-rose-700/70 text-rose-100 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs';
            const msgWrap = document.createElement('div');
            msgWrap.className = 'flex items-center gap-2 font-medium';
            const icon = document.createElement('i');
            icon.className = 'fa-solid fa-lock text-rose-400';
            const txt = document.createElement('span');
            txt.textContent = `Add-on features are read-only (${cur} users / ${lim} licensed).`;
            msgWrap.appendChild(icon);
            msgWrap.appendChild(txt);

            const btn = document.createElement('button');
            btn.type = 'button';
            btn.dataset.action = 'requestLicense';
            btn.className = 'shrink-0 px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-xs font-semibold transition flex items-center gap-1.5';
            const bIcon = document.createElement('i');
            bIcon.className = 'fa-solid fa-envelope';
            btn.appendChild(bIcon);
            btn.appendChild(document.createTextNode(' Request License'));

            banner.appendChild(msgWrap);
            banner.appendChild(btn);
        } else if (data.over_limit && data.grace_days_remaining !== null && data.grace_days_remaining !== undefined) {
            banner.className = 'p-3.5 rounded-xl border bg-amber-950/70 border-amber-700/70 text-amber-100 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs';
            const msgWrap = document.createElement('div');
            msgWrap.className = 'flex items-center gap-2 font-medium';
            const icon = document.createElement('i');
            icon.className = 'fa-solid fa-triangle-exclamation text-amber-400';
            const txt = document.createElement('span');
            txt.textContent = `${cur} users exceed the ${lim}-user limit. Add-on features become read-only in ${data.grace_days_remaining} days.`;
            msgWrap.appendChild(icon);
            msgWrap.appendChild(txt);

            const btn = document.createElement('button');
            btn.type = 'button';
            btn.dataset.action = 'requestLicense';
            btn.className = 'shrink-0 px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-xs font-semibold transition flex items-center gap-1.5';
            const bIcon = document.createElement('i');
            bIcon.className = 'fa-solid fa-envelope';
            btn.appendChild(bIcon);
            btn.appendChild(document.createTextNode(' Request License'));

            banner.appendChild(msgWrap);
            banner.appendChild(btn);
        } else {
            banner.className = 'hidden';
        }
    }

    const addonSelectors = [
        '#tab-radius',
        '#tab-registrations',
        '#modal-self-service-password-settings',
        '#tab-azure',
        '#tab-federation',
        '#tab-sysvol'
    ];
    const writeKeywords = ['save', 'apply', 'approve', 'reject', 'delete', 'remove', 'add', 'create', 'repin', 'sync', 'reset', 'purge', 'enable', 'disable', 'test', 'disconnect', 'generate', 'submit'];
    const readKeywords = ['refresh', 'reload', 'view', 'close', 'cancel', 'copy', 'export', 'download', 'tab'];

    for (const sel of addonSelectors) {
        const container = document.querySelector(sel);
        if (!container) continue;
        const btns = container.querySelectorAll('button');
        btns.forEach((btn) => {
            const label = (btn.innerText || '').toLowerCase();
            const action = (btn.dataset.action || '').toLowerCase();
            const isReadOnlySafe = readKeywords.some((k) => action.includes(k) || label.trim() === k || label.trim().startsWith('close'));
            const isWrite = btn.type === 'submit' || writeKeywords.some((k) => action.includes(k) || label.includes(k));
            if (!isWrite || isReadOnlySafe) return;

            const existingLock = btn.querySelector('i[data-lic-lock="1"]');
            if (data.readonly) {
                btn.disabled = true;
                btn.classList.add('opacity-50', 'cursor-not-allowed');
                btn.title = 'Read-only mode: license user limit exceeded';
                if (!existingLock) {
                    const lock = document.createElement('i');
                    lock.className = 'fa-solid fa-lock mr-1';
                    lock.dataset.licLock = '1';
                    btn.prepend(lock);
                }
            } else {
                if (existingLock) {
                    existingLock.remove();
                    btn.disabled = false;
                    btn.classList.remove('opacity-50', 'cursor-not-allowed');
                    if (btn.title === 'Read-only mode: license user limit exceeded') btn.title = '';
                }
            }
        });
    }
}
window.updateLicenseReadonlyUI = updateLicenseReadonlyUI;

function _buildLicenseRequestBody(status) {
    const info = (status && status.request_info) || {};
    const lines = [
        `Hostname: ${info.hostname || 'unknown'}`,
        `Product Version: ${info.product_version || 'unknown'}`,
        `AD Realm: ${info.realm || 'UNCONFIGURED'}`,
        `Domain SID: ${info.domain_sid || 'UNAVAILABLE'}`,
        `Current Enabled Users: ${info.current_users ?? 0}`,
        `Current License ID: ${info.license_id || 'COMMUNITY-TIER-200'}`,
        `Current Tier: ${info.tier || 'Community Edition'}`,
        `Current Max Users: ${info.max_users ?? 200}`,
        `Current Expiry: ${info.expiry_date || 'PERPETUAL'}`,
        `Generated At (UTC): ${info.generated_at || new Date().toISOString()}`,
        '',
        'Required users: ____',
        'Organisation: ____',
        'Contact name/phone: ____'
    ];
    return lines.join('\n');
}

async function requestLicense() {
    let status = lastLicenseStatus;
    try {
        const res = await fetch(`${API_BASE}/license/status`, { headers: getAuthHeaders() });
        if (res.ok) {
            status = await res.json();
            lastLicenseStatus = status;
        }
    } catch (e) {
        // use cached status if available
    }

    if (typeof ensureTabLoaded === 'function') {
        await ensureTabLoaded('license');
    }

    const modal = document.getElementById('lic-request-modal');
    if (modal && modal.parentElement !== document.body) {
        document.body.appendChild(modal);
    }
    const pre = document.getElementById('lic-request-pre');
    const salesEl = document.getElementById('lic-request-sales-email');
    if (salesEl) salesEl.textContent = (status && status.sales_contact) || '';
    if (pre) pre.textContent = _buildLicenseRequestBody(status);
    if (modal) modal.classList.remove('hidden');
}

function closeLicenseRequestModal() {
    const modal = document.getElementById('lic-request-modal');
    if (modal) modal.classList.add('hidden');
}

function openLicenseRequestEmail() {
    const status = lastLicenseStatus || {};
    const info = status.request_info || {};
    const to = status.sales_contact || '';
    const subject = `ZclockID License Request – ${info.realm || 'UNCONFIGURED'} – ${info.current_users ?? 0} users`;
    const body = _buildLicenseRequestBody(status);
    const href = `mailto:${to}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
    const link = document.createElement('a');
    link.href = href;
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    link.remove();
}

async function copyLicenseRequest() {
    const pre = document.getElementById('lic-request-pre');
    const text = pre ? pre.textContent : _buildLicenseRequestBody(lastLicenseStatus);
    try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(text);
        } else {
            throw new Error('Clipboard API unavailable');
        }
        if (typeof showToast === 'function') showToast('License request details copied to clipboard.', 'success');
    } catch (err) {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
        if (typeof showToast === 'function') showToast('License request details copied to clipboard.', 'success');
    }
}

window.requestLicense = requestLicense;
window.closeLicenseRequestModal = closeLicenseRequestModal;
window.openLicenseRequestEmail = openLicenseRequestEmail;
window.copyLicenseRequest = copyLicenseRequest;

function renderLicenseStatus(data) {
    if (!data) return;

    // 1. Subscription Status & Badge
    const badgeEl = document.getElementById('lic-card-badge');
    const tierEl = document.getElementById('lic-card-tier');
    const statusDescEl = document.getElementById('lic-card-status-desc');

    if (badgeEl) {
        if (data.status === 'ACTIVE') {
            badgeEl.className = 'px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950 text-emerald-400 border border-emerald-800';
            badgeEl.innerText = 'ENTERPRISE LICENSED';
        } else if (data.status === 'EXPIRED') {
            badgeEl.className = 'px-2 py-0.5 rounded text-[10px] font-bold bg-amber-950 text-amber-400 border border-amber-800';
            badgeEl.innerText = 'EXPIRED';
        } else if (data.status === 'INVALID_SIGNATURE') {
            badgeEl.className = 'px-2 py-0.5 rounded text-[10px] font-bold bg-rose-950 text-rose-400 border border-rose-800';
            badgeEl.innerText = 'INVALID SIGNATURE';
        } else {
            badgeEl.className = 'px-2 py-0.5 rounded text-[10px] font-bold bg-sky-950 text-sky-400 border border-sky-800';
            badgeEl.innerText = 'FREE TIER (UP TO 200)';
        }
    }

    if (tierEl) tierEl.innerText = data.tier || 'Community Edition';
    if (statusDescEl) statusDescEl.innerText = data.status_label || (data.is_licensed ? 'Commercial Subscription' : 'Free for general use (up to 200 users)');

    // 2. Capacity & Utilization Meter
    const curUsersEl = document.getElementById('lic-card-current-users');
    const maxUsersEl = document.getElementById('lic-card-max-users');
    const utilPctEl = document.getElementById('lic-card-util-pct');
    const progressEl = document.getElementById('lic-card-progress');
    const remainingEl = document.getElementById('lic-card-remaining');

    const curCount = data.current_users || 0;
    const maxUsers = data.is_unlimited ? 'Unlimited' : (data.max_users || 200);
    const utilPct = data.is_unlimited ? 0 : (data.utilization_pct || 0);

    if (curUsersEl) curUsersEl.innerText = curCount.toLocaleString();
    if (maxUsersEl) maxUsersEl.innerText = typeof maxUsers === 'number' ? maxUsers.toLocaleString() : maxUsers;
    if (utilPctEl) utilPctEl.innerText = `${utilPct}%`;

    if (progressEl) {
        progressEl.style.width = `${Math.min(100, Math.max(2, utilPct))}%`;
        if (utilPct >= 100) {
            progressEl.className = 'bg-rose-500 h-1.5 rounded-full transition-all duration-300';
            if (utilPctEl) utilPctEl.className = 'text-xs font-mono font-bold text-rose-400';
        } else if (utilPct >= 80) {
            progressEl.className = 'bg-amber-500 h-1.5 rounded-full transition-all duration-300';
            if (utilPctEl) utilPctEl.className = 'text-xs font-mono font-bold text-amber-400';
        } else {
            progressEl.className = 'bg-emerald-500 h-1.5 rounded-full transition-all duration-300';
            if (utilPctEl) utilPctEl.className = 'text-xs font-mono font-bold text-emerald-400';
        }
    }

    if (remainingEl) {
        if (data.is_unlimited) {
            remainingEl.innerText = 'Unlimited capacity';
        } else {
            const rem = data.remaining_capacity || 0;
            remainingEl.innerText = `${rem.toLocaleString()} slots remaining`;
        }
    }

    // 3. System Validity
    const expiryEl = document.getElementById('lic-card-expiry');
    const daysEl = document.getElementById('lic-card-days-remaining');
    const validityIcon = document.getElementById('lic-card-validity-icon');

    if (expiryEl) {
        if (data.is_perpetual) {
            expiryEl.innerText = 'Perpetual';
        } else if (data.expiry_date && data.expiry_date !== 'INVALID') {
            expiryEl.innerText = `Valid until ${data.expiry_date}`;
        } else {
            expiryEl.innerText = 'Invalid / Expired';
        }
    }

    if (daysEl) {
        if (data.is_perpetual) {
            daysEl.innerText = data.is_licensed ? 'Lifetime Enterprise License (No Expiration)' : 'Community Edition (No Expiration)';
        } else if (data.days_remaining !== null && data.days_remaining !== undefined) {
            if (data.days_remaining === 0) {
                daysEl.innerText = 'Subscription has expired';
            } else {
                daysEl.innerText = `${data.days_remaining} days remaining`;
            }
        } else {
            daysEl.innerText = 'Standard validity';
        }
    }

    if (validityIcon) {
        if (data.is_perpetual) {
            validityIcon.className = 'fa-solid fa-infinity text-sky-400 text-sm';
        } else if (data.status === 'EXPIRED') {
            validityIcon.className = 'fa-solid fa-clock text-rose-400 text-sm';
        } else {
            validityIcon.className = 'fa-solid fa-calendar-check text-emerald-400 text-sm';
        }
    }

    // 4. Organization & ID
    const orgEl = document.getElementById('lic-card-org');
    const idEl = document.getElementById('lic-card-id');
    if (orgEl) {
        orgEl.innerText = data.organization || 'Community / General Use';
        orgEl.title = data.organization || 'Community / General Use';
    }
    if (idEl) idEl.innerText = data.license_id || 'COMMUNITY-TIER-200';

    // 5. Alert Banner for Warnings / Over-limit
    const alertBanner = document.getElementById('lic-alert-banner');
    const alertIcon = document.getElementById('lic-alert-icon');
    const alertTitle = document.getElementById('lic-alert-title');
    const alertMsg = document.getElementById('lic-alert-message');

    if (alertBanner) {
        if (data.readonly) {
            alertBanner.className = 'p-4 rounded-xl border bg-rose-950/60 border-rose-800 text-rose-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3';
            if (alertIcon) alertIcon.className = 'fa-solid fa-lock text-base mt-0.5 text-rose-400';
            if (alertTitle) alertTitle.innerText = 'Add-On Features Read-Only';
            if (alertMsg) alertMsg.innerText = `Current enabled user count (${curCount}) exceeds subscribed capacity (${maxUsers}) and the grace period has expired. Please upload or request an enterprise license.`;
            alertBanner.classList.remove('hidden');
        } else if (data.over_limit) {
            alertBanner.className = 'p-4 rounded-xl border bg-amber-950/60 border-amber-800 text-amber-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3';
            if (alertIcon) alertIcon.className = 'fa-solid fa-triangle-exclamation text-base mt-0.5 text-amber-400';
            if (alertTitle) alertTitle.innerText = 'User Capacity Limit Exceeded (Grace Period)';
            const graceTxt = (data.grace_days_remaining !== null && data.grace_days_remaining !== undefined) ? ` Add-on features become read-only in ${data.grace_days_remaining} days.` : '';
            if (alertMsg) alertMsg.innerText = `Current user count (${curCount}) exceeds subscribed capacity (${maxUsers}).${graceTxt}`;
            alertBanner.classList.remove('hidden');
        } else if (data.status === 'EXPIRED') {
            alertBanner.className = 'p-4 rounded-xl border bg-amber-950/60 border-amber-800 text-amber-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3';
            if (alertIcon) alertIcon.className = 'fa-solid fa-clock text-base mt-0.5 text-amber-400';
            if (alertTitle) alertTitle.innerText = 'Enterprise License Expired';
            if (alertMsg) alertMsg.innerText = `Your subscription expired on ${data.expiry_date}. The appliance has reverted to Free Community mode (up to 200 users). Please upload an updated zclockid.lic file.`;
            alertBanner.classList.remove('hidden');
        } else if (data.status === 'INVALID_SIGNATURE' || data.status === 'INVALID_BINDING') {
            alertBanner.className = 'p-4 rounded-xl border bg-rose-950/60 border-rose-800 text-rose-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3';
            if (alertIcon) alertIcon.className = 'fa-solid fa-shield-xmark text-base mt-0.5 text-rose-400';
            if (alertTitle) alertTitle.innerText = data.status === 'INVALID_BINDING' ? 'Domain Binding Mismatch' : 'Cryptographic Signature Verification Failed';
            if (alertMsg) alertMsg.innerText = data.error_detail || 'The installed license file failed verification.';
            alertBanner.classList.remove('hidden');
        } else {
            alertBanner.classList.add('hidden');
        }
    }

    // 6. Detailed Table Fields
    const detOrg = document.getElementById('lic-det-org');
    const detId = document.getElementById('lic-det-id');
    const detTier = document.getElementById('lic-det-tier');
    const detCap = document.getElementById('lic-det-capacity');
    const detIssued = document.getElementById('lic-det-issued');
    const detExpiry = document.getElementById('lic-det-expiry');
    const detSig = document.getElementById('lic-det-sig');

    if (detOrg) detOrg.innerText = data.organization || 'Community / General Use';
    if (detId) detId.innerText = data.license_id || 'COMMUNITY-TIER-200';
    if (detTier) detTier.innerText = data.tier || 'Community Edition';
    if (detCap) detCap.innerText = data.is_unlimited ? 'Unlimited Users' : `${(data.max_users || 200).toLocaleString()} Users ${data.is_licensed ? '(Enterprise)' : '(Free Community)'}`;
    if (detIssued) detIssued.innerText = data.issued_date || 'N/A';
    if (detExpiry) detExpiry.innerText = data.is_perpetual ? 'Perpetual (No Expiration)' : (data.expiry_date || 'N/A');

    if (detSig) {
        if (data.is_licensed && data.is_valid) {
            detSig.className = 'px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950 text-emerald-400 border border-emerald-800';
            detSig.innerText = 'ED25519 VERIFIED';
        } else if (!data.is_licensed) {
            detSig.className = 'px-2 py-0.5 rounded text-[10px] font-bold bg-sky-950 text-sky-400 border border-sky-800';
            detSig.innerText = 'COMMUNITY BASELINE';
        } else {
            detSig.className = 'px-2 py-0.5 rounded text-[10px] font-bold bg-rose-950 text-rose-400 border border-rose-800';
            detSig.innerText = 'SIGNATURE FAILED';
        }
    }

    // 7. Buttons: Download & Remove License
    const btnDownload = document.getElementById('btn-download-license');
    const removeContainer = document.getElementById('lic-remove-container');
    if (btnDownload) {
        if (data.is_licensed) btnDownload.classList.remove('hidden');
        else btnDownload.classList.add('hidden');
    }
    if (removeContainer) {
        if (data.is_licensed) removeContainer.classList.remove('hidden');
        else removeContainer.classList.add('hidden');
    }
}

// File Selection Handler
function handleLicenseFileSelect(event) {
    const file = event.target.files && event.target.files[0];
    if (!file) return;

    stagedLicenseFile = file;
    const nameEl = document.getElementById('lic-selected-file-name');
    const sizeEl = document.getElementById('lic-selected-file-size');
    const infoEl = document.getElementById('lic-selected-file-info');
    const btnUpload = document.getElementById('btn-submit-license-upload');

    if (nameEl) nameEl.innerText = file.name;
    if (sizeEl) sizeEl.innerText = `(${(file.size / 1024).toFixed(1)} KB)`;
    if (infoEl) infoEl.classList.remove('hidden');
    if (btnUpload) btnUpload.disabled = false;
}

function clearSelectedLicenseFile() {
    stagedLicenseFile = null;
    const fileInput = document.getElementById('lic-file-input');
    if (fileInput) fileInput.value = '';
    const infoEl = document.getElementById('lic-selected-file-info');
    if (infoEl) infoEl.classList.add('hidden');
    const btnUpload = document.getElementById('btn-submit-license-upload');
    if (btnUpload) btnUpload.disabled = true;
}

// Upload & Activate
async function submitLicenseUpload() {
    if (!stagedLicenseFile) {
        alert("Please select a valid zclockid.lic file first.");
        return;
    }

    const btn = document.getElementById('btn-submit-license-upload');
    const feedback = document.getElementById('lic-upload-feedback');
    const origHtml = btn.innerHTML;

    btn.disabled = true;
    btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Cryptographically Verifying...`;
    if (feedback) feedback.classList.add('hidden');

    try {
        const formData = new FormData();
        formData.append('file', stagedLicenseFile);

        const token = localStorage.getItem('zclockid_token');
        const headers = {};
        if (token) headers['Authorization'] = `Bearer ${token}`;

        const res = await fetch(`${API_BASE}/license/upload`, {
            method: 'POST',
            headers: headers,
            body: formData
        });

        const data = await res.json();
        if (res.ok) {
            if (feedback) {
                feedback.className = 'p-3 rounded-lg text-xs border bg-emerald-950/60 border-emerald-800 text-emerald-300 flex items-center gap-2';
                feedback.innerHTML = `<i class="fa-solid fa-circle-check text-emerald-400"></i> ${escapeHtml(data.message || 'License activated successfully!')}`;
                feedback.classList.remove('hidden');
            }
            clearSelectedLicenseFile();
            fetchLicenseStatus();
        } else {
            if (feedback) {
                feedback.className = 'p-3 rounded-lg text-xs border bg-rose-950/60 border-rose-800 text-rose-300 flex items-center gap-2';
                feedback.innerHTML = `<i class="fa-solid fa-triangle-exclamation text-rose-400"></i> ${escapeHtml(data.detail || 'Failed to activate license.')}`;
                feedback.classList.remove('hidden');
            }
        }
    } catch (err) {
        if (feedback) {
            feedback.className = 'p-3 rounded-lg text-xs border bg-rose-950/60 border-rose-800 text-rose-300 flex items-center gap-2';
            feedback.innerHTML = `<i class="fa-solid fa-triangle-exclamation text-rose-400"></i> Upload error: ${escapeHtml(err.message)}`;
            feedback.classList.remove('hidden');
        }
    } finally {
        btn.disabled = false;
        btn.innerHTML = origHtml;
    }
}

// Download Active License
function downloadActiveLicense() {
    const token = localStorage.getItem('zclockid_token');
    window.location.href = `${API_BASE}/license/download?token=${encodeURIComponent(token || '')}`;
}

// Remove License
async function confirmAndRemoveLicense() {
    if (!confirm("Are you sure you want to remove this enterprise license?\n\nThis removes the license from all paired domain controllers and reverts to the Free Community Tier (up to 200 users).")) {
        return;
    }

    try {
        const res = await fetch(`${API_BASE}/license/remove`, {
            method: 'DELETE',
            headers: getAuthHeaders()
        });
        const data = await res.json();
        if (res.ok) {
            const rep = Array.isArray(data.replication) && data.replication.length > 0
                ? ' | Partners: ' + data.replication.map((r) => `${r.partner}: ${r.ok ? 'OK' : 'FAILED'}`).join(', ')
                : '';
            const msg = (data.message || "License removed successfully. Appliance reverted to Community Free Tier.") + rep;
            if (typeof showToast === 'function') showToast(msg, 'success', 6000);
            else alert(msg);
            fetchLicenseStatus();
        } else {
            if (typeof showToast === 'function') showToast(`Failed to remove license: ${data.detail}`, 'error');
            else alert(`Failed to remove license: ${data.detail}`);
        }
    } catch (err) {
        if (typeof showToast === 'function') showToast(`Error removing license: ${err.message}`, 'error');
        else alert(`Error removing license: ${err.message}`);
    }
}
