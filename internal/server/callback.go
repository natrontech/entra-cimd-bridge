package server

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/natrontech/entra-cimd-bridge/internal/signing"
	"github.com/natrontech/entra-cimd-bridge/internal/upstream"
)

// handleCallback passes the IdP's code on to the client at the redirect URI the signed state names, sealed so only that client can redeem it
func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	// Without a genuine state the bridge can't know where the code may go, and an unsigned one would let anyone pick the destination
	var st flowState
	if err := s.ring.Verify(purposeState, q.Get("state"), &st); err != nil {
		s.metrics.inc("bridge_callbacks_total", "outcome", "invalid_state")
		s.log.WarnContext(r.Context(), "Rejected a callback without a valid state", slog.Any("error", err))
		message := "This sign-in can't be completed. Start it again from your app."
		if errors.Is(err, signing.ErrExpired) {
			message = "This sign-in took too long. Start it again from your app."
		}
		s.errorPage(w, http.StatusBadRequest, "Sign-in failed", message)
		return
	}

	// A genuine state from another browser means someone else started this sign-in, so neither a code nor an error goes to their redirect URI
	if !s.sameBrowser(r, st.Browser) {
		s.metrics.inc("bridge_callbacks_total", "outcome", "wrong_browser")
		s.log.WarnContext(r.Context(), "Rejected a callback from another browser than the one that started the sign-in", slog.String("client_id", st.ClientID), slog.String("resource", st.Resource))
		s.errorPage(w, http.StatusBadRequest, "Sign-in failed", "This sign-in was started in another browser. Start it again from your app.")
		return
	}

	// An answer at another provider's callback isn't from the one this sign-in is for, whose token endpoint must never see its code
	res, ok := s.byURI[st.Resource]
	if !ok || s.issuer+r.URL.EscapedPath() != res.callbackURL {
		s.metrics.inc("bridge_callbacks_total", "outcome", "wrong_provider")
		s.log.WarnContext(r.Context(), "Rejected a callback that isn't the one of the sign-in's provider", slog.String("client_id", st.ClientID), slog.String("resource", st.Resource))
		s.errorPage(w, http.StatusBadRequest, "Sign-in failed", "This sign-in can't be completed. Start it again from your app.")
		return
	}

	if idpError := q.Get("error"); idpError != "" {
		code, description := upstream.AuthorizeError(idpError, q.Get("error_description"))
		s.metrics.inc("bridge_callbacks_total", "outcome", "error")
		s.log.InfoContext(r.Context(), "The IdP returned an error",
			slog.String("client_id", st.ClientID),
			slog.String("resource", st.Resource),
			slog.String("error", idpError),
			slog.String("error_description", q.Get("error_description")),
		)
		s.redirectError(w, r, st.RedirectURI, st.State, code, description, http.StatusFound)
		return
	}
	code := q.Get("code")
	if code == "" {
		s.metrics.inc("bridge_callbacks_total", "outcome", "error")
		s.redirectError(w, r, st.RedirectURI, st.State, "server_error", "The identity provider returned no code.", http.StatusFound)
		return
	}
	code = s.ring.Seal(code, purposeCode, st.ClientID, st.Resource, st.RedirectURI)
	s.metrics.inc("bridge_callbacks_total", "outcome", "code")
	s.redirectToClient(w, r, st.RedirectURI, url.Values{"code": {code}, "state": {st.State}}, http.StatusFound)
}
