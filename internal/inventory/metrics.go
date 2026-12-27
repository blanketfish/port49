package inventory

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Metrics is what the service exports on metrics_listen. No label names a
// device; source names are configuration, not device identity.
type Metrics struct {
	// Syncs counts syncs by trigger (startup, schedule, retry, api, signal,
	// webhook, policy) and outcome (published, unchanged, refused, failed).
	Syncs *prometheus.CounterVec
	// SyncRefused is 1 while the last sync that read its sources was refused — over a bound,
	// empty, admitting none, a device in two sources — and the bundle
	// published is older than the sources: the alarm for a mistyped filter.
	SyncRefused prometheus.Gauge
	// SyncFailing is 1 while any source's last fetch failed, or the last
	// sync failed for the policy file or the state directory. It has no
	// source label: the last two are no source's, the log names each
	// source, and SourceErrors counts by source.
	SyncFailing  prometheus.Gauge
	SourceErrors *prometheus.CounterVec
	// LeftOut is how many devices the last sync left out for a name or text
	// that could not reach a line safely (Decided 10).
	LeftOut prometheus.Gauge
	// WithoutAddress is how many devices the last sync read that have no
	// address: published, and never able to log in.
	WithoutAddress prometheus.Gauge
	// DevicesHeld is how many devices keep their old record, because a change of their key, transport or address is held, and
	// AddressesClaimed how many of their old addresses the sources give to another device.
	DevicesHeld, AddressesClaimed prometheus.Gauge
	// DevicesHidden is how many new devices the sources left out for a field their token can't see, or that couldn't be checked.
	DevicesHidden prometheus.Gauge
	// ServedLost counts devices a bundle stopped serving, because they lost
	// their address or were left out. Only a device the bundle before it
	// served raises it, so a new device never does.
	ServedLost  prometheus.Counter
	Published   prometheus.Gauge
	PublishedAt prometheus.Gauge
	Devices     prometheus.Gauge
	// LastGood is when a sync last ended published or unchanged: alert on
	// time() minus it, beside SyncRefused and SyncFailing.
	LastGood       prometheus.Gauge
	MirrorFailures prometheus.Counter
	// MirrorBehind is 1 while the mirror's copy differs from the bundle
	// published: a fresh pod with the service down would start from it.
	MirrorBehind prometheus.Gauge
	APIRefused   *prometheus.CounterVec
	// ServerCertExpiry is when a listener's certificate expires, by listener (api, webhook). The webhook's is there only if it has one
	// of its own.
	ServerCertExpiry *prometheus.GaugeVec
	// SourceHung is 1 while a source's fetch, abandoned past sync_timeout,
	// has not returned (spec §10): that source is not asked meanwhile.
	SourceHung *prometheus.GaugeVec
	// SiteShared is, by source, the devices whose site the source left unset because two places have its name.
	SiteShared *prometheus.GaugeVec
	// GenericDevices is how many devices the last good sync's bundle serves
	// with the generic adapter (spec §8, "Unknown platforms").
	GenericDevices prometheus.Gauge
	// Webhooks counts deliveries on webhook_listen, by source (configuration;
	// "" when the path names none) and outcome (accepted, duplicate, stale,
	// bad_signature, unsigned, too_large, bad_body, bad_content_type,
	// unknown_source, bad_path; tls_handshake, source "", from the server's
	// error log).
	Webhooks *prometheus.CounterVec
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Syncs: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_inventory_syncs_total",
			Help: "Syncs, by trigger and outcome."}, []string{"trigger", "outcome"}),
		SyncRefused: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_sync_refused",
			Help: "1 while the last sync that could read its sources was refused, so the service still publishes an older inventory."}),
		SyncFailing: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_sync_failing",
			Help: "1 while any source's last read failed, or the policy file or the state directory did not work at the last sync."}),
		SourceErrors: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_inventory_source_errors_total",
			Help: "Failed fetches from an inventory source, by source."}, []string{"source"}),
		LeftOut: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_devices_left_out",
			Help: "Devices the last sync left out, because they have no platform, or because a name or another text of theirs holds characters that are not safe to print or pass on, or because they have the old address of a device whose change is held."}),
		Published: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_published_sequence",
			Help: "The sequence number of the published inventory."}),
		PublishedAt: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_published_timestamp_seconds",
			Help: "The Unix time the current inventory was published."}),
		Devices: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_devices",
			Help: "Devices in the published inventory."}),
		LastGood: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_last_good_sync_timestamp_seconds",
			Help: "The Unix time of the last sync that worked, whether or not it found a change."}),
		MirrorFailures: prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_inventory_mirror_write_failures_total",
			Help: "Failed writes of the inventory copy in the mirror directory."}),
		MirrorBehind: prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_mirror_behind",
			Help: "1 while the copy in the mirror directory differs from the published inventory."}),
		APIRefused: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_inventory_api_refused_total",
			Help: "API requests refused, by reason (untrusted, forbidden, bad_path)."}, []string{"reason"}),
	}
	m.SourceHung = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_inventory_source_hung",
		Help: "1 while a fetch from this source is still stuck after the service gave up on it at sync_timeout."}, []string{"source"})
	m.SiteShared = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_inventory_devices_site_shared",
		Help: "Devices in the last sync whose site is not set, because two places in the source have the same name for it. A scope that matches site does not select them, and a key group that names the site does not choose a key for them."}, []string{"source"})
	m.ServerCertExpiry = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "port49_inventory_server_cert_expiry_timestamp_seconds",
		Help: "The Unix time when the inventory service's own certificate expires, by listener (api, webhook)."}, []string{"listener"})
	m.GenericDevices = prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_generic_platform_devices",
		Help: "Devices in the last good sync whose platform port49 does not know, so they get its generic platform settings."})
	m.WithoutAddress = prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_devices_without_address",
		Help: "Devices in the last sync that have no address, so port49 can't serve them."})
	m.DevicesHeld = prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_devices_held",
		Help: "Devices whose new shared key, transport or address the service holds back until someone allows or undoes the change. They keep working as before."})
	m.AddressesClaimed = prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_held_addresses_claimed",
		Help: "Old addresses of held devices that the source of truth gives to another device now. port49 still treats whoever connects from one as the held device."})
	m.DevicesHidden = prometheus.NewGauge(prometheus.GaugeOpts{Name: "port49_inventory_devices_hidden",
		Help: "New devices the last sync left out, because the source's token can't see a field of theirs or port49 couldn't check whether it can."})
	m.ServedLost = prometheus.NewCounter(prometheus.CounterOpts{Name: "port49_inventory_served_devices_lost_total",
		Help: "Devices that port49 served until a sync found them without an address or had to leave them out. A new device never counts."})
	m.Webhooks = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_inventory_webhooks_total",
		Help: "Webhook deliveries, by source and outcome."}, []string{"source", "outcome"})
	// process_start_time_seconds among them: the first sync can lose a device before the first scrape,
	// so port49_inventory_served_device_lost reads the uptime too.
	reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	reg.MustRegister(m.Syncs, m.SyncRefused, m.SyncFailing, m.SourceErrors, m.LeftOut, m.Published, m.PublishedAt,
		m.Devices, m.LastGood, m.MirrorFailures, m.MirrorBehind, m.APIRefused, m.ServerCertExpiry, m.SourceHung, m.SiteShared, m.GenericDevices,
		m.WithoutAddress, m.DevicesHeld, m.AddressesClaimed, m.DevicesHidden, m.ServedLost, m.Webhooks)
	return m
}
