package inventory

import (
	"context"
	"fmt"
	"io"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/sot"
)

// Source is one source of truth the service syncs from (spec §10,
// "Connectors and sync cadence"). Fetch returns every device the source
// holds, as facts: name, platform, addresses, attributes, transport. It
// never returns a key assignment (spec §13, decision 30). A source that
// cannot answer returns an error, and the sync keeps the bundle published.
// Fetch MUST return when ctx ends: the syncer gives each sync sync_timeout
// (default 5m), and a source that outlives it holds the schedule and a
// shutdown. Plan 6c's NetBox and Nautobot connectors implement it.
type Source interface {
	Name() string
	Fetch(ctx context.Context) (admission.Inventory, error)
}

// Confirmer is a Source that confirms a device is gone before it reads as
// removed (sot.Source). Before each Fetch the syncer gives it the names the
// bundle in force holds for it, so it confirms against what devices are
// served, not its own last read, which a refused or abandoned sync discards,
// and not nothing after a restart (plan 6c final review M2).
type Confirmer interface {
	ConfirmAgainst(names []string)
}

// TLSKeeper is a Source that never moves a device off TLS because its
// transport field was emptied (sot.Source; spec §10, "A synced device's
// transport"). Before each Fetch the syncer gives it the names of the devices
// the bundle in force holds on TLS, from every source; none before the first.
type TLSKeeper interface {
	WasOnTLS(names map[string]bool)
}

// FleetKeeper is a Source that may leave out a new device whose field its token can't see, and so has to know every device that port49
// serves now, whichever source it came from. ok is whether an inventory is published. The syncer gives them before each Fetch.
type FleetKeeper interface {
	PublishedAnywhere(devices []admission.Device, ok bool)
}

// PublishedKeeper is a Source that must not take a value from a served device when it can't check whether its token may
// see that value (sot.Source). Before each Fetch the syncer gives it the devices the bundle in force holds from it; none
// before the first.
type PublishedKeeper interface {
	LastPublished(devices []admission.Device)
}

// TypeKeeper is a Source that must not read a site from a place of another kind because a location type went missing (sot.Source). The
// service keeps, beside the published list, by attribute, the type each was read from, and gives it before each Fetch. known is false
// when the record is missing beside a published list or can't be read.
type TypeKeeper interface {
	SiteTypes(seen map[string]string, known bool)
	TypesSeen() map[string]string
}

// DryCopier is a Source that a dry run reads through a copy: one that leaves nothing behind in the source, and says what it
// would say to log (sot.Source). The dry run carries those lines in its result.
type DryCopier interface {
	DryCopy(log io.Writer) Source
}

var (
	_ TypeKeeper      = (*sot.Source)(nil)
	_ Confirmer       = (*sot.Source)(nil)
	_ TLSKeeper       = (*sot.Source)(nil)
	_ PublishedKeeper = (*sot.Source)(nil)
	_ FleetKeeper     = (*sot.Source)(nil)
)

// maxSourceFile bounds a file source's read as inventory_file's is bounded.
const maxSourceFile = 64 << 20

// FileSource is the file connector spec §10 requires regardless: an
// inventory file in port49d's schema, read behind the write fence, since
// whoever can write it decides scope membership and the addresses a mint
// hands out within one pull.
type FileSource struct{ SourceName, Path string }

func (f FileSource) Name() string { return f.SourceName }

// Fetch reads the file. A key group or a device's key_ref pin refuses it
// whole, naming the device: key assignment is reviewed policy (plan 6b owner
// decision 3), and a file that carries one was written for port49d's own
// inventory_file, whose reader assigns what it says.
func (f FileSource) Fetch(context.Context) (admission.Inventory, error) {
	raw, err := fence.Read(f.Path, maxSourceFile, "file source")
	if err != nil {
		return admission.Inventory{}, err
	}
	inv, err := admission.ParseFile(raw, f.Path)
	if err != nil {
		return admission.Inventory{}, err
	}
	if len(inv.KeyGroups) > 0 {
		return admission.Inventory{}, fmt.Errorf("%s carries key_groups; the inventory service never assigns keys: "+
			"move the block to the policy file", f.Path)
	}
	for i, d := range inv.Devices {
		if d.KeyRef == "" {
			continue
		}
		if !bundle.DeviceNameOK(d.Name) {
			// A key group cannot match a position: the name is fixed first.
			return admission.Inventory{}, fmt.Errorf("%s: device %s pins key_ref; the inventory service never "+
				"assigns keys, and its name is not one a policy key group can match: fix its name at the source, "+
				"then move the pin to the policy file", f.Path, deviceLabel(i, d.Name))
		}
		// The fix names the device: a pin is a policy key group matching
		// the name, tier 1 (Task 3a).
		return admission.Inventory{}, fmt.Errorf("%s: device %s pins key_ref; the inventory service never "+
			"assigns keys: pin it in the policy file with {match: {name: %s}, key_ref: ...}, which is tier 1, "+
			"and remove the pin here", f.Path, d.Name, d.Name)
	}
	return inv, nil
}

// NewSources builds each configured source; log is where a netbox or
// nautobot source says what it found. Load has refused every type this
// build does not have; a CA file that cannot be read stops the start here.
func NewSources(cfgs []SourceConfig, log io.Writer) ([]Source, error) {
	var out []Source
	for _, c := range cfgs {
		switch c.Type {
		case "file":
			out = append(out, FileSource{SourceName: c.Name, Path: c.Path})
		case "netbox", "nautobot":
			s, err := sot.New(sot.Config{Name: c.Name, Product: c.Type, URL: c.URL, CAFile: c.CAFile, Token: c.Token,
				Profile: c.Profile, API: c.API, PageSize: c.PageSize, Mapping: c.Mapping,
				VirtualMachines: c.VirtualMachines, Log: log})
			if err != nil {
				return nil, fmt.Errorf("port49-inventory: %w", err)
			}
			out = append(out, s)
		default:
			return nil, fmt.Errorf("port49-inventory: source %s: type %s is not built", c.Name, c.Type)
		}
	}
	return out, nil
}

// deviceLabel is a device as a line names it: its name where the name can
// reach a line as it is (bundle.NameOK, so a name too long to admit is still quoted), and otherwise
// its position.
func deviceLabel(i int, name string) string {
	if bundle.NameOK(name) { // a name too long to admit still quotes, so the line names the device
		return name
	}
	return fmt.Sprintf("#%d", i)
}
