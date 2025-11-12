// Chargement des données au démarrage
document.addEventListener('DOMContentLoaded', function() {
    console.log('Dashboard loaded - starting data fetch...');
    loadDashboardData();
    setInterval(loadDashboardData, 30000);
    
    // Initialiser les graphiques avec des données factices pour la démo
    initDemoCharts();
    
    // Initialiser les fonctionnalités avancées
    initAdvancedFeatures();
});

async function loadDashboardData() {
    try {
        console.log('Fetching data from API...');
        
        const [statsResponse, threatsResponse] = await Promise.all([
            fetch('/api/stats'),
            fetch('/api/threats?per_page=5')
        ]);

        if (!statsResponse.ok) throw new Error('Stats API failed: ' + statsResponse.status);
        if (!threatsResponse.ok) throw new Error('Threats API failed: ' + threatsResponse.status);

        const stats = await statsResponse.json();
        const threatsData = await threatsResponse.json();

        console.log('Stats data received:', stats);
        console.log('Threats data received:', threatsData);

        // Extraire les menaces de l'objet de réponse
        const threats = threatsData.threats || [];

        updateSummaryCards(stats);
        updateTables(stats);
        updateCountryTypeTables(stats);
        updateRecentThreats(threats);
        updateCharts(stats);
        
    } catch (error) {
        console.error('Erreur chargement données:', error);
        showError('Erreur de chargement des données: ' + error.message);
    }
}

function updateSummaryCards(stats) {
    const highRisk = stats.threat_levels?.find(l => l._id >= 85)?.count || 0;
    
    document.getElementById('total-threats').textContent = stats.total_ips?.toLocaleString() || '0';
    document.getElementById('high-risk').textContent = highRisk.toLocaleString();
    document.getElementById('countries').textContent = stats.top_countries?.length || '0';
}

function updateTables(stats) {
    console.log('Updating tables with:', stats);
    
    // 1. Tableau Top 5 Pays
    const countriesTable = document.getElementById('top-countries-table');
    if (!countriesTable) {
        console.error('ERROR: Element #top-countries-table not found!');
        return;
    }
    
    if (stats.top_countries && stats.top_countries.length > 0) {
        const top5Countries = stats.top_countries.slice(0, 5);
        const total = top5Countries.reduce((sum, country) => sum + country.count, 0);
        
        countriesTable.innerHTML = top5Countries.map(country => {
            const percentage = total > 0 ? Math.round((country.count / total) * 100) : 0;
            const countryCode = getCountryCode(country._id);
            const flagClass = countryCode ? `fi fi-${countryCode.toLowerCase()}` : 'fas fa-globe';
            
            return `
                <tr>
                    <td>
                        <span class="${flagClass}" style="font-size: 1.2rem;"></span>
                    </td>
                    <td class="fw-bold">${country._id || 'Inconnu'}</td>
                    <td class="text-end">${country.count?.toLocaleString() || '0'}</td>
                    <td><span class="badge bg-primary">${percentage}%</span></td>
                </tr>
            `;
        }).join('');
    } else {
        console.warn('No countries data for table');
        countriesTable.innerHTML = `
            <tr>
                <td colspan="4" class="text-center text-muted">
                    <i class="fas fa-exclamation-triangle"></i> Aucune donnée de pays disponible
                </td>
            </tr>
        `;
    }
}

// Fonction pour mettre à jour les tableaux France et Tunisie
function updateCountryTypeTables(stats) {
    console.log('Updating country type tables with:', stats);
    
    // 1. Tableau Top 10 France par type
    const franceTable = document.getElementById('top-france-table');
    if (franceTable && stats.top_france_types) {
        if (stats.top_france_types.length > 0) {
            const totalFrance = stats.top_france_types.reduce((sum, item) => sum + item.count, 0);
            
            franceTable.innerHTML = stats.top_france_types.slice(0, 10).map(item => {
                const percentage = totalFrance > 0 ? Math.round((item.count / totalFrance) * 100) : 0;
                
                return `
                    <tr>
                        <td class="fw-bold">${item._id || 'Inconnu'}</td>
                        <td class="text-end">${item.count?.toLocaleString() || '0'}</td>
                        <td><span class="badge bg-primary">${percentage}%</span></td>
                    </tr>
                `;
            }).join('');
        } else {
            franceTable.innerHTML = `
                <tr>
                    <td colspan="3" class="text-center text-muted">
                        <i class="fas fa-exclamation-triangle"></i> Aucune donnée pour la France
                    </td>
                </tr>
            `;
        }
    }
    
    // 2. Tableau Top 10 Tunisie par type
    const tunisiaTable = document.getElementById('top-tunisia-table');
    if (tunisiaTable && stats.top_tunisia_types) {
        if (stats.top_tunisia_types.length > 0) {
            const totalTunisia = stats.top_tunisia_types.reduce((sum, item) => sum + item.count, 0);
            
            tunisiaTable.innerHTML = stats.top_tunisia_types.slice(0, 10).map(item => {
                const percentage = totalTunisia > 0 ? Math.round((item.count / totalTunisia) * 100) : 0;
                
                return `
                    <tr>
                        <td class="fw-bold">${item._id || 'Inconnu'}</td>
                        <td class="text-end">${item.count?.toLocaleString() || '0'}</td>
                        <td><span class="badge bg-primary">${percentage}%</span></td>
                    </tr>
                `;
            }).join('');
        } else {
            tunisiaTable.innerHTML = `
                <tr>
                    <td colspan="3" class="text-center text-muted">
                        <i class="fas fa-exclamation-triangle"></i> Aucune donnée pour la Tunisie
                    </td>
                </tr>
            `;
        }
    }
}

function updateRecentThreats(threats) {
    const tbody = document.getElementById('recent-threats');
    if (!tbody) return;

    if (!threats || threats.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="5" class="text-center text-muted">
                    <i class="fas fa-search"></i> Aucune menace récente
                </td>
            </tr>
        `;
        return;
    }

    tbody.innerHTML = threats.map(threat => {
        const geo = threat.metadata?.geo || {};
        
        return `
            <tr>
                <td><code>${threat.ip || 'N/A'}</code></td>
                <td>${geo.country || 'Inconnu'}</td>
                <td><span class="badge bg-info">${threat.source || 'Unknown'}</span></td>
                <td>${formatDate(threat.timestamp)}</td>
                <td>
                    <button class="btn btn-sm btn-outline-primary view-details" data-ip="${threat.ip}">
                        <i class="fas fa-eye"></i>
                    </button>
                </td>
            </tr>
        `;
    }).join('');

    // Ajouter les gestionnaires d'événements pour les boutons de détails
    document.querySelectorAll('.view-details').forEach(btn => {
        btn.addEventListener('click', function() {
            const ip = this.getAttribute('data-ip');
            viewThreatDetails(ip);
        });
    });
}

// Fonctions pour la page threats.html
let currentPage = 1;
const perPage = 20;
let totalPages = 1;

function initThreatsPage() {
    loadThreats();
    document.getElementById('refresh-btn').addEventListener('click', function() {
        currentPage = 1;
        loadThreats();
    });
    document.getElementById('source-filter').addEventListener('change', function() {
        currentPage = 1;
        loadThreats();
    });
    document.getElementById('score-filter').addEventListener('change', function() {
        currentPage = 1;
        loadThreats();
    });
    
    // Ajouter les écouteurs d'événements pour la pagination
    document.getElementById('prev-page').addEventListener('click', function(e) {
        e.preventDefault();
        if (currentPage > 1) {
            currentPage--;
            loadThreats();
        }
    });
    
    document.getElementById('next-page').addEventListener('click', function(e) {
        e.preventDefault();
        if (currentPage < totalPages) {
            currentPage++;
            loadThreats();
        }
    });
}

async function loadThreats() {
    try {
        const source = document.getElementById('source-filter').value;
        const minScore = document.getElementById('score-filter').value;
        
        const response = await fetch(`/api/threats?page=${currentPage}&per_page=${perPage}&min_score=${minScore}${source ? '&source=' + source : ''}`);
        const data = await response.json();
        
        if (!response.ok) {
            throw new Error(data.error || `HTTP error ${response.status}`);
        }
        
        // Mettre à jour le nombre total de pages
        totalPages = data.total_pages || 1;
        
        updateThreatsTable(data.threats || []);
        updatePagination(data.total, data.page, data.per_page, data.total_pages);
    } catch (error) {
        console.error('Erreur chargement menaces:', error);
        document.getElementById('threats-table').innerHTML = `
            <tr>
                <td colspan="9" class="text-center text-danger">
                    <i class="fas fa-exclamation-triangle"></i> Erreur de chargement des données: ${error.message}
                </td>
            </tr>
        `;
    }
}

function updateThreatsTable(threats) {
    const tbody = document.getElementById('threats-table');
    if (!tbody) return;
    
    if (!threats || threats.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="9" class="text-center text-muted">
                    <i class="fas fa-search"></i> Aucune menace trouvée avec ces filtres
                </td>
            </tr>
        `;
        return;
    }

    tbody.innerHTML = threats.map(threat => {
        const geo = threat.metadata?.geo || {};
        const rawDate = threat.timestamp?.$date || threat.timestamp;
        const timestamp = new Date(rawDate);

        return `
            <tr>
                <td><code>${threat.ip || 'N/A'}</code></td>
                <td>${geo.country || 'N/A'}</td>
                <td>${geo.city || 'N/A'}</td>
                <td><span class="badge bg-secondary">${threat.type || 'unknown'}</span></td>
                <td><span class="threat-score score-${getScoreClass(threat.threat_score)}">${threat.threat_score || 0}</span></td>
                <td><span class="badge bg-info">${threat.source || 'unknown'}</span></td>
                <td><span class="badge bg-${getReliabilityClass(threat.reliability)}">${threat.reliability || 'unknown'}</span></td>
                <td>${formatDate(threat.timestamp)}</td>
                <td>
                    <button class="btn btn-sm btn-outline-primary" onclick="showIpDetails('${threat.ip}')">
                        <i class="fas fa-info-circle"></i>
                    </button>
                </td>
            </tr>
        `;
    }).join('');
}

function getScoreClass(score) {
    if (!score) return 'low';
    if (score >= 85) return 'high';
    if (score >= 70) return 'medium';
    return 'low';
}

function getReliabilityClass(reliability) {
    const classes = {
        'very_high': 'success',
        'high': 'primary',
        'medium': 'warning',
        'low': 'danger',
        'unknown': 'secondary'
    };
    return classes[reliability] || 'secondary';
}

async function showIpDetails(ip) {
    try {
        const response = await fetch(`/api/ip/${ip}`);
        if (!response.ok) {
            throw new Error(`HTTP error ${response.status}`);
        }
        
        const details = await response.json();
        const modalContent = document.getElementById('ip-details-content');
        const geo = details.metadata?.geo || {};
        
        modalContent.innerHTML = `
            <div class="row">
                <div class="col-md-6">
                    <h6>Informations de base</h6>
                    <table class="table table-sm">
                        <tr><th>IP:</th><td><code>${details.ip || 'N/A'}</code></td></tr>
                        <tr><th>Type:</th><td><span class="badge bg-secondary">${details.type || 'N/A'}</span></td></tr>
                        <tr><th>Score:</th><td><span class="threat-score score-${getScoreClass(details.threat_score)}">${details.threat_score || 0}</span></td></tr>
                        <tr><th>Source:</th><td><span class="badge bg-info">${details.source || 'N/A'}</span></td></tr>
                        <tr><th>Fiabilité:</th><td><span class="badge bg-${getReliabilityClass(details.reliability)}">${details.reliability || 'N/A'}</span></td></tr>
                    </table>
                </div>
                <div class="col-md-6">
                    <h6>Géolocalisation</h6>
                    <table class="table table-sm">
                        <tr><th>Pays:</th><td>${geo.country || 'N/A'}</td></tr>
                        <tr><th>Ville:</th><td>${geo.city || 'N/A'}</td></tr>
                        <tr><th>Coordonnées:</th><td>${geo.latitude || 'N/A'}, ${geo.longitude || 'N/A'}</td></tr>
                        <tr><th>Fuseau horaire:</th><td>${geo.timezone || 'N/A'}</td></tr>
                    </table>
                </div>
            </div>
            ${details.metadata?.tags && details.metadata.tags.length > 0 ? `
            <h6>Tags</h6>
            <div class="tags-container">
                ${details.metadata.tags.map(tag => `<span class="badge bg-light text-dark me-1">${tag}</span>`).join('')}
            </div>
            ` : ''}
        `;
        
        new bootstrap.Modal(document.getElementById('ipDetailsModal')).show();
    } catch (error) {
        console.error('Erreur détails IP:', error);
        alert('Erreur de chargement des détails: ' + error.message);
    }
}

function updatePagination(totalItems, currentPage, perPage, totalPages) {
    const prevPage = document.getElementById('prev-page');
    const nextPage = document.getElementById('next-page');
    const pageInfo = document.querySelector('.page-info');
    
    if (!prevPage || !nextPage || !pageInfo) return;
    
    // Mettre à jour l'info de la page
    pageInfo.textContent = `Page ${currentPage} sur ${totalPages}`;
    
    // Activer/désactiver les boutons précédent/suivant
    prevPage.classList.toggle('disabled', currentPage <= 1);
    nextPage.classList.toggle('disabled', currentPage >= totalPages);
    
    // Afficher ou masquer la pagination
    const pagination = document.getElementById('pagination');
    if (pagination) {
        pagination.style.display = totalPages <= 1 ? 'none' : 'flex';
    }
}

function initDemoCharts() {
    // Graphique d'évolution des menaces (factice pour la démo)
    const evolutionCtx = document.createElement('canvas');
    const evolutionContainer = document.getElementById('threat-evolution-chart');
    if (evolutionContainer) {
        evolutionContainer.innerHTML = '';
        evolutionContainer.appendChild(evolutionCtx);
        
        new Chart(evolutionCtx, {
            type: 'line',
            data: {
                labels: ['Jan', 'Fév', 'Mar', 'Avr', 'Mai', 'Juin'],
                datasets: [{
                    label: 'Menaces détectées',
                    data: [65, 59, 80, 81, 56, 75],
                    borderColor: '#ff9500ff',
                    backgroundColor: 'rgba(246, 124, 11, 0.13)',
                    fill: true,
                    tension: 0.4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        display: false
                    }
                },
                scales: {
                    x: {
                        ticks: {
                            color: '#ffffff',
                            font: {
                                size: 13
                            }
                        },
                        grid: {
                            color: 'rgba(255, 255, 255, 0)',
                            lineWidth: 0.5
                        }
                    },
                    y: {
                        ticks: {
                            color: '#ffffff',
                            font: {
                                size: 13
                            }
                        },
                        grid: {
                            color: 'rgba(255,255,255,0.1)',
                            lineWidth: 1
                        }
                    }
                }
            }
        });
    }

    // Graphique des types de menaces (factice pour la démo)
    const typesCtx = document.createElement('canvas');
    const typesContainer = document.getElementById('threat-types-chart');
    if (typesContainer) {
        typesContainer.innerHTML = '';
        typesContainer.appendChild(typesCtx);
        
        new Chart(typesCtx, {
            type: 'bar',
            data: {
                labels: ['Phishing', 'Malware', 'DDoS', 'Brute Force'],
                datasets: [{
                    data: [45, 25, 15, 15],
                    backgroundColor: [
                        '#00aaffff',
                        '#ff8400ff',
                        '#f4bf00ff',
                        '#ee03ffff'
                    ]
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: false,
                scales: {
                    x: {
                        ticks: {
                            color: '#ffffff',
                        }
                    },
                    y: {
                        ticks: {
                            color: '#ffffff',
                        }
                    }
                }
            }
        });
    }

    // Graphique des niveaux de menace (Polar Area)
    const levelsCtx = document.createElement('canvas');
    const levelsContainer = document.getElementById('threat-levels-chart');
    if (levelsContainer) {
        levelsContainer.innerHTML = '';
        levelsContainer.appendChild(levelsCtx);
        
        new Chart(levelsCtx, {
            type: 'polarArea',
            data: {
                labels: ['High Risk (85+)', 'Medium Risk (70-84)', 'Low Risk (0-69)'],
                datasets: [{
                    data: [5243, 3856, 4918],
                    backgroundColor: [
                        '#ff6384',
                        '#ffce56',
                        '#4bc0c0'
                    ]
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'right',
                        labels: {
                            color: '#ffffff',
                            font: {
                                size: 12
                            }
                        }
                    }
                }
            }
        });
    }
}

// Fonction pour formater correctement la date
function formatDate(dateString) {
    if (!dateString) return 'N/A';
    
    try {
        // Gérer le format MongoDB { "$date": "ISO_DATE_STRING" }
        if (typeof dateString === 'object' && dateString.$date) {
            dateString = dateString.$date;
        }
        
        const date = new Date(dateString);
        
        if (isNaN(date.getTime())) {
            // Essayer avec timestamp en secondes
            if (/^\d+$/.test(dateString)) {
                const timestamp = dateString.length === 10 ? parseInt(dateString) * 1000 : parseInt(dateString);
                const dateFromTimestamp = new Date(timestamp);
                if (!isNaN(dateFromTimestamp.getTime())) {
                    return dateFromTimestamp.toLocaleDateString();
                }
            }
            return 'N/A';
        }
        
        return date.toLocaleDateString() + " " + date.toLocaleTimeString();
    } catch (error) {
        console.error('Erreur format date:', error);
        return 'N/A';
    }
}

function updateCharts(stats) {
    // Mise à jour du graphique Polar Area avec les données réelles
    if (stats.threat_levels) {
        // Préparer les données pour le graphique Polar Area
        const highRisk = stats.threat_levels.find(l => l._id >= 85)?.count || 0;
        const mediumRisk = stats.threat_levels.find(l => l._id >= 70 && l._id < 85)?.count || 0;
        const lowRisk = stats.threat_levels.find(l => l._id < 70)?.count || 0;
        
        // Mettre à jour le graphique
        const levelsChart = Chart.getChart("threat-levels-chart");
        if (levelsChart) {
            levelsChart.data.datasets[0].data = [highRisk, mediumRisk, lowRisk];
            levelsChart.update();
        }
    }
}

// Fonction pour convertir le nom du pays en code ISO
function getCountryCode(countryName) {
    const countryMap = {
        'United States': 'us', 'USA': 'us', 'United States of America': 'us',
        'China': 'cn', 'Russia': 'ru', 'Germany': 'de', 'United Kingdom': 'gb',
        'UK': 'gb', 'France': 'fr', 'Canada': 'ca', 'Japan': 'jp', 'Australia': 'au',
        'Brazil': 'br', 'India': 'in', 'Italy': 'it', 'Spain': 'es', 'Netherlands': 'nl',
        'Switzerland': 'ch', 'Sweden': 'se', 'Norway': 'no', 'Denmark': 'dk', 'Finland': 'fi',
        'Poland': 'pl', 'Ukraine': 'ua', 'Turkey': 'tr', 'South Korea': 'kr', 'Singapore': 'sg',
        'Mexico': 'mx', 'South Africa': 'za', 'Egypt': 'eg', 'Nigeria': 'ng', 'Kenya': 'ke',
        'Vietnam': 'vn', 'Thailand': 'th', 'Malaysia': 'my', 'Indonesia': 'id', 'Philippines': 'ph',
        'Pakistan': 'pk', 'Bangladesh': 'bd', 'Saudi Arabia': 'sa', 'United Arab Emirates': 'ae',
        'Israel': 'il', 'Iran': 'ir', 'Iraq': 'iq', 'Afghanistan': 'af', 'Greece': 'gr',
        'Portugal': 'pt', 'Belgium': 'be', 'Austria': 'at', 'Czech Republic': 'cz', 'Hungary': 'hu',
        'Romania': 'ro', 'Bulgaria': 'bg', 'Serbia': 'rs', 'Croatia': 'hr', 'Slovakia': 'sk',
        'Slovenia': 'si', 'Lithuania': 'lt', 'Latvia': 'lv', 'Estonia': 'ee', 'Ireland': 'ie',
        'Argentina': 'ar', 'Chile': 'cl', 'Colombia': 'co', 'Peru': 'pe', 'Venezuela': 've',
        'Ecuador': 'ec', 'Bolivia': 'bo', 'Paraguay': 'py', 'Uruguay': 'uy', 'Costa Rica': 'cr',
        'Panama': 'pa', 'Dominican Republic': 'do', 'Puerto Rico': 'pr', 'Jamaica': 'jm',
        'Algeria': 'dz', 'Morocco': 'ma', 'Tunisia': 'tn', 'Libya': 'ly', 'Sudan': 'sd',
        'Ethiopia': 'et', 'Ghana': 'gh', 'Cameroon': 'cm', 'Ivory Coast': 'ci', 'Senegal': 'sn',
        'Mali': 'ml', 'Burkina Faso': 'bf', 'Niger': 'ne', 'Chad': 'td', 'Somalia': 'so',
        'Uganda': 'ug', 'Tanzania': 'tz', 'Zambia': 'zm', 'Zimbabwe': 'zw', 'Angola': 'ao',
        'Mozambique': 'mz', 'Madagascar': 'mg', 'Botswana': 'bw', 'Namibia': 'na', 'Mauritius': 'mu',
        'Rwanda': 'rw', 'Burundi': 'bi', 'Malawi': 'mw', 'Lesotho': 'ls', 'Eswatini': 'sz'
    };
    
    return countryMap[countryName] || null;
}

// Fonction pour afficher les erreurs
function showError(message) {
    // Remove any existing alerts
    document.querySelectorAll('.alert').forEach(alert => alert.remove());
    
    const errorDiv = document.createElement('div');
    errorDiv.className = 'alert alert-danger alert-dismissible fade show m-3';
    errorDiv.innerHTML = 
        `<strong>Erreur!</strong> ${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>`;
    
    document.querySelector('.main-content').prepend(errorDiv);
}

// Fonction pour afficher les détails d'une menace
function viewThreatDetails(ip) {
    const modalContent = document.getElementById('ip-details-content');
    if (!modalContent) return;
    
    modalContent.innerHTML = 
        `<div class="text-center py-4">
            <div class="spinner-border text-primary" role="status">
                <span class="visually-hidden">Loading...</span>
            </div>
            <p class="mt-2">Chargement des détails pour ${ip}...</p>
        </div>`;
    
    const modalElement = document.getElementById('ipDetailsModal');
    if (!modalElement) return;
    
    const modal = new bootstrap.Modal(modalElement);
    modal.show();
    
    fetch(`/api/ip/${ip}`)
        .then(response => {
            if (!response.ok) throw new Error('HTTP error ' + response.status);
            return response.json();
        })
        .then(details => {
            const geo = details.metadata?.geo || {};
            
            modalContent.innerHTML = 
                `<div class="row">
                    <div class="col-md-6">
                        <h6>Informations de base</h6>
                        <table class="table table-sm">
                            <tr><th>IP:</th><td><code>${details.ip || 'N/A'}</code></td></tr>
                            <tr><th>Type:</th><td><span class="badge bg-secondary">${details.type || 'N/A'}</span></td></tr>
                            <tr><th>Score:</th><td><span class="threat-score score-${getScoreClass(details.threat_score)}">${details.threat_score || 0}</span></td></tr>
                            <tr><th>Source:</th><td><span class="badge bg-info">${details.source || 'N/A'}</span></td></tr>
                            <tr><th>Fiabilité:</th><td><span class="badge bg-${getReliabilityClass(details.reliability)}">${details.reliability || 'N/A'}</span></td></tr>
                            <tr><th>Date:</th><td>${formatDate(details.timestamp)}</td></tr>
                        </table>
                    </div>
                    <div class="col-md-6">
                        <h6>Géolocalisation</h6>
                        <table class="table table-sm">
                            <tr><th>Pays:</th><td>${geo.country || 'N/A'}</td></tr>
                            <tr><th>Ville:</th><td>${geo.city || 'N/A'}</td></tr>
                            <tr><th>Coordonnées:</th><td>${geo.latitude || 'N/A'}, ${geo.longitude || 'N/A'}</td></tr>
                            <tr><th>Fuseau horaire:</th><td>${geo.timezone || 'N/A'}</td></tr>
                        </table>
                    </div>
                </div>
                ${details.metadata?.tags && details.metadata.tags.length > 0 ? 
                `<h6>Tags</h6>
                <div class="tags-container">
                    ${details.metadata.tags.map(tag => `<span class="badge bg-light text-dark me-1">${tag}</span>`).join('')}
                </div>` : ''}`;
        })
        .catch(error => {
            console.error('Erreur détails IP:', error);
            modalContent.innerHTML = 
                `<div class="alert alert-danger">
                    <i class="fas fa-exclamation-triangle me-2"></i>Erreur de chargement des détails: ${error.message}
                </div>`;
        });
}

function initAdvancedFeatures() {
    console.log('Advanced features initialized');
    // Initialisation des fonctionnalités avancées si nécessaire
}

// Gestionnaire d'erreurs global
window.addEventListener('error', function(e) {
    console.error('Global error:', e.error);
    showError('Une erreur inattendue s\'est produite');
});

// Initialisation automatique de la page threats si les éléments existent
if (document.getElementById('threats-table')) {
    initThreatsPage();
}