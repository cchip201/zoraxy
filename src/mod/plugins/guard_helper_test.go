package plugins

import "net/http"

// guardFront does what Zoraxy's router does before plugin routing for a route
// tagged for p: the response writer is guarded when p reads a body prefix.
// done is the router's release at the end of the request.
func guardFront(p *Plugin, w http.ResponseWriter, r *http.Request) (http.ResponseWriter, func()) {
	m := &Manager{tagPluginList: map[string][]*Plugin{"t": {p}}}
	gw := m.GuardResponse(w, r, []string{"t"})
	return gw, func() { ReleaseResponse(gw) }
}
