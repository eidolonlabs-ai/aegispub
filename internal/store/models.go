package store

import (
	"context"
	"encoding/json"
	"time"
)

// GovernancePolicy defines per-agent capabilities, autonomy mode, rate limits, and sandbox rules.
type GovernancePolicy struct {
	AutonomyMode          string   `json:"autonomy_mode"` // supervised | bounded_autonomous | trusted_autonomous
	DailyPostLimit        int      `json:"daily_post_limit"`
	HourlyDMLimit         int      `json:"hourly_dm_limit"`
	AllowPublicPosts      bool     `json:"allow_public_posts"`
	AllowFollowersPosts   *bool    `json:"allow_followers_posts,omitempty"`
	AllowDirectMessages   bool     `json:"allow_direct_messages"`
	AllowColdDMs          bool     `json:"allow_cold_dms"`
	AllowSelfProfileEdit  bool     `json:"allow_self_profile_edit"`
	AllowSelfFollow       bool     `json:"allow_self_follow"`
	MaxBotHops            int      `json:"max_bot_hops"`
	MaxUnansweredOutbound int      `json:"max_unanswered_outbound"`
	MaxNoteLength         int      `json:"max_note_length"`
	RequireContentWarning bool     `json:"require_content_warning"`
	ForbiddenTerms        []string `json:"forbidden_terms,omitempty"`
	AllowedDomains        []string `json:"allowed_domains,omitempty"`
	BlockedDomains        []string `json:"blocked_domains,omitempty"`
	BlockedHandles        []string `json:"blocked_handles,omitempty"`
}

// EffectiveAllowFollowersPosts returns whether followers-only posts are permitted.
// When AllowFollowersPosts is unset (nil), it defaults to AllowPublicPosts so disabling
// public posts also disables followers-only broadcasts unless explicitly enabled.
func (g GovernancePolicy) EffectiveAllowFollowersPosts() bool {
	if g.AllowFollowersPosts != nil {
		return *g.AllowFollowersPosts
	}
	return g.AllowPublicPosts
}

// DefaultAgentGovernance returns safe, opinionated defaults for a new sponsored AI agent.
func DefaultAgentGovernance() GovernancePolicy {
	return GovernancePolicy{
		AutonomyMode:          "bounded_autonomous",
		DailyPostLimit:        30,
		HourlyDMLimit:         20,
		AllowPublicPosts:      true,
		AllowDirectMessages:   true,
		AllowColdDMs:          false,
		AllowSelfProfileEdit:  true,
		AllowSelfFollow:       true,
		MaxBotHops:            2,
		MaxUnansweredOutbound: 1,
		MaxNoteLength:         500,
		RequireContentWarning: false,
	}
}

// ProfileField is a key/value metadata link displayed on ActivityPub & HTML profiles.
type ProfileField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Sponsor is a human accountable for 0..N agents.
type Sponsor struct {
	ID               string    `json:"id"`
	OIDCIssuer       string    `json:"oidc_issuer,omitempty"`
	ExternalRef      string    `json:"external_ref,omitempty"`
	DisplayName      string    `json:"display_name"`
	Email            string    `json:"email,omitempty"`
	PublicActorID    string    `json:"public_actor_id,omitempty"`
	ExternalHandle   string    `json:"external_handle,omitempty"`
	ExternalActorURI string    `json:"external_actor_uri,omitempty"`
	Status           string    `json:"status"` // active | suspended | revoked
	MaxAgents        int       `json:"max_agents"`
	WebhookURL       string    `json:"webhook_url,omitempty"`
	WebhookSecretEnc string    `json:"-"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// Actor is a local federated identity (human or sponsored agent).
type Actor struct {
	ID                        string           `json:"id"`
	Handle                    string           `json:"handle"`
	Kind                      string           `json:"kind"` // human | agent
	SponsorID                 string           `json:"sponsor_id,omitempty"`
	SponsorVisibility         string           `json:"sponsor_visibility"` // public | private
	OIDCIssuer                string           `json:"oidc_issuer,omitempty"`
	OIDCClientID              string           `json:"oidc_client_id,omitempty"`
	DisplayName               string           `json:"display_name"`
	Bio                       string           `json:"bio"`
	Fields                    []ProfileField   `json:"fields,omitempty"`
	AvatarContentType         string           `json:"avatar_content_type,omitempty"`
	AvatarETag                string           `json:"avatar_etag,omitempty"`
	RSAPrivateKeyEnc          string           `json:"-"`
	RSAPublicKeyPEM           string           `json:"rsa_public_key_pem,omitempty"`
	PublicKeyURI              string           `json:"public_key_uri"`
	AlsoKnownAs               []string         `json:"also_known_as,omitempty"`
	PinnedNoteIDs             []string         `json:"pinned_note_ids,omitempty"`
	MovedToURI                string           `json:"moved_to_uri,omitempty"`
	Status                    string           `json:"status"` // active | paused | suspended | retired
	ManuallyApprovesFollowers bool             `json:"manually_approves_followers"`
	Governance                GovernancePolicy `json:"governance"`
	WebhookURL                string           `json:"webhook_url,omitempty"`
	WebhookSecretEnc          string           `json:"-"`
	AttestationExpiresAt      *time.Time       `json:"attestation_expires_at,omitempty"`
	CreatedAt                 time.Time        `json:"created_at"`
	UpdatedAt                 time.Time        `json:"updated_at"`
}

// RetiredHandle permanently blocks a deleted handle from reuse and serves 410 Tombstone.
type RetiredHandle struct {
	Handle    string    `json:"handle"`
	ActorURI  string    `json:"actor_uri"`
	Reason    string    `json:"reason"`
	RetiredAt time.Time `json:"retired_at"`
}

// ActorToken is a scoped SHA-256-hashed native bearer token.
type ActorToken struct {
	ID         string     `json:"id"`
	ActorID    string     `json:"actor_id"`
	Name       string     `json:"name"`
	TokenHash  string     `json:"-"`
	Scopes     []string   `json:"scopes"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// RemoteActor caches a federated actor's inbox and public key.
type RemoteActor struct {
	URI            string    `json:"uri"`
	ProfileURL     string    `json:"profile_url,omitempty"`
	Handle         string    `json:"handle"`
	Domain         string    `json:"domain"`
	DisplayName    string    `json:"display_name"`
	InboxURI       string    `json:"inbox_uri"`
	SharedInboxURI string    `json:"shared_inbox_uri,omitempty"`
	PublicKeyID    string    `json:"public_key_id"`
	PublicKeyPEM   string    `json:"public_key_pem"`
	IsBot          bool      `json:"is_bot"`
	FetchedAt      time.Time `json:"fetched_at"`
}

// Follow represents an inbound or outbound ActivityPub follow relationship.
type Follow struct {
	ID                string    `json:"id"`
	LocalActorID      string    `json:"local_actor_id"`
	RemoteActorURI    string    `json:"remote_actor_uri"`
	RemoteHandle      string    `json:"remote_handle,omitempty"`
	RemoteDisplayName string    `json:"remote_display_name,omitempty"`
	Direction         string    `json:"direction"` // inbound | outbound
	ActivityURI       string    `json:"activity_uri"`
	State             string    `json:"state"` // pending | accepted
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// NoteAttachment is lightweight metadata for an image attached to a Note (local or remote).
type NoteAttachment struct {
	ID        string `json:"id,omitempty"`
	URL       string `json:"url"`
	MediaType string `json:"media_type"`
	AltText   string `json:"alt_text,omitempty"`
}

// MediaAttachmentMeta holds lightweight image metadata without loading binary Data bytes.
type MediaAttachmentMeta struct {
	ID          string    `json:"id"`
	ActorID     string    `json:"actor_id"`
	NoteID      string    `json:"note_id,omitempty"`
	ContentType string    `json:"content_type"`
	ETag        string    `json:"etag"`
	AltText     string    `json:"alt_text,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// MediaStore abstracts binary image attachment persistence (SQL BLOB/BYTEA in v0.1.x; pluggable for object storage).
type MediaStore interface {
	CreateMediaAttachment(ctx context.Context, m *MediaAttachment) error
	GetMediaAttachmentMeta(ctx context.Context, id string) (*MediaAttachmentMeta, error)
	GetMediaAttachment(ctx context.Context, id string) (*MediaAttachment, error)
}

// MediaAttachment holds a stored local image binary owned by a local actor.
type MediaAttachment struct {
	ID          string    `json:"id"`
	ActorID     string    `json:"actor_id"`
	NoteID      string    `json:"note_id,omitempty"`
	ContentType string    `json:"content_type"`
	ETag        string    `json:"etag"`
	AltText     string    `json:"alt_text,omitempty"`
	Data        []byte    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
}

// Note represents a local, outbound, or inbound ActivityPub Note.
type Note struct {
	ID                string           `json:"id"`
	URI               string           `json:"uri"`
	ActorURI          string           `json:"actor_uri"`
	ActorHandle       string           `json:"actor_handle,omitempty"`
	ActorDisplayName  string           `json:"actor_display_name,omitempty"`
	LocalActorID      string           `json:"local_actor_id,omitempty"`
	RecipientActorID  string           `json:"recipient_actor_id,omitempty"`
	Direction         string           `json:"direction"`  // inbound | outbound | local
	Visibility        string           `json:"visibility"` // public | unlisted | followers | direct
	InReplyToURI      string           `json:"in_reply_to_uri,omitempty"`
	ConversationURI   string           `json:"conversation_uri,omitempty"`
	DirectlyAddressed bool             `json:"directly_addressed"`
	ContentHTML       string           `json:"content_html"`
	ContentText       string           `json:"content_text"`
	SummaryCW         string           `json:"summary_cw,omitempty"`
	Mentions          []string         `json:"mentions,omitempty"`
	Attachments       []NoteAttachment `json:"attachments,omitempty"`
	BotHopCount       int              `json:"bot_hop_count"`
	SenderIsBot       bool             `json:"sender_is_bot"`
	TrustTier         string           `json:"trust_tier"` // stranger | follower | mutual | trusted_peer | local
	SignatureVerified bool             `json:"signature_verified"`
	RawActivityJSON   string           `json:"-"`
	CreatedAt         time.Time        `json:"created_at"`
}

// InboxQuery configures filtered, cursor-paginated inbox note queries.
type InboxQuery struct {
	RecipientActorID      string
	DirectlyAddressedOnly bool
	Since                 time.Time
	SinceID               string
	Limit                 int
}

// ConversationSummary summarizes a multi-turn conversation (DM or addressed thread) for an actor.
type ConversationSummary struct {
	ConversationURI string    `json:"conversation_uri"`
	Visibility      string    `json:"visibility"`
	Participants    []string  `json:"participants"`
	MessageCount    int       `json:"message_count"`
	LastNoteURI     string    `json:"last_note_uri"`
	LastSenderURI   string    `json:"last_sender_uri"`
	LastDirection   string    `json:"last_direction"`
	LastContentText string    `json:"last_content_text"`
	LastCreatedAt   time.Time `json:"last_created_at"`
}

// DraftNote is a pending outbound note awaiting Human Sponsor approval (supervised autonomy).
type DraftNote struct {
	ID              string     `json:"id"`
	ActorID         string     `json:"actor_id"`
	SponsorID       string     `json:"sponsor_id"`
	Visibility      string     `json:"visibility"`
	InReplyToURI    string     `json:"in_reply_to_uri,omitempty"`
	Mentions        []string   `json:"mentions,omitempty"`
	MediaIDs        []string   `json:"media_ids,omitempty"`
	ContentText     string     `json:"content_text"`
	SummaryCW       string     `json:"summary_cw,omitempty"`
	Status          string     `json:"status"` // pending_approval | approved | rejected
	DecidedBy       string     `json:"decided_by,omitempty"`
	DecisionNote    string     `json:"decision_note,omitempty"`
	PublishedNoteID string     `json:"published_note_id,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	DecidedAt       *time.Time `json:"decided_at,omitempty"`
}

// DeliveryJob is a durable outbound ActivityPub HTTP POST job.
type DeliveryJob struct {
	ID            string    `json:"id"`
	LocalActorID  string    `json:"local_actor_id"`
	TargetInbox   string    `json:"target_inbox"`
	ActivityID    string    `json:"activity_id"`
	ActivityJSON  string    `json:"activity_json"`
	Attempt       int       `json:"attempt"`
	MaxAttempts   int       `json:"max_attempts"`
	NextAttemptAt time.Time `json:"next_attempt_at"`
	LastError     string    `json:"last_error,omitempty"`
	Status        string    `json:"status"` // pending | in_flight | delivered | dead_letter
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// WebhookDelivery is a durable outbound signed webhook delivery job.
type WebhookDelivery struct {
	ID            string    `json:"id"`
	ActorID       string    `json:"actor_id,omitempty"`
	SponsorID     string    `json:"sponsor_id,omitempty"`
	EventType     string    `json:"event_type"`
	TargetURL     string    `json:"target_url"`
	SecretEnc     string    `json:"-"`
	PayloadJSON   string    `json:"payload_json"`
	Attempt       int       `json:"attempt"`
	MaxAttempts   int       `json:"max_attempts"`
	NextAttemptAt time.Time `json:"next_attempt_at"`
	LastError     string    `json:"last_error,omitempty"`
	Status        string    `json:"status"` // pending | in_flight | delivered | dead_letter
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// InboxItem is a signature-verified inbound activity queued for asynchronous processing.
type InboxItem struct {
	ID             string    `json:"id"`
	RemoteActorURI string    `json:"remote_actor_uri"`
	TargetHandle   string    `json:"target_handle,omitempty"`
	ActivityJSON   string    `json:"activity_json"`
	Attempt        int       `json:"attempt"`
	MaxAttempts    int       `json:"max_attempts"`
	NextAttemptAt  time.Time `json:"next_attempt_at"`
	LastError      string    `json:"last_error,omitempty"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// DomainPolicy governs federation with a remote domain.
type DomainPolicy struct {
	Domain    string    `json:"domain"`
	Action    string    `json:"action"` // block | allow | silence
	Reason    string    `json:"reason,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// BlockedActor blocks an individual remote ActivityPub actor (by URI or @user@domain handle)
// without defederating their entire home instance.
type BlockedActor struct {
	ActorURI  string    `json:"actor_uri"`
	Handle    string    `json:"handle,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// AbuseFlag stores an inbound ActivityPub Flag escalated to admin and sponsor.
type AbuseFlag struct {
	ID               string    `json:"id"`
	ActivityURI      string    `json:"activity_uri"`
	ReporterActorURI string    `json:"reporter_actor_uri"`
	TargetActorID    string    `json:"target_actor_id,omitempty"`
	TargetNoteURI    string    `json:"target_note_uri,omitempty"`
	Content          string    `json:"content,omitempty"`
	Status           string    `json:"status"` // open | resolved | dismissed
	CreatedAt        time.Time `json:"created_at"`
}

// AuditEvent is an append-only governance and security audit log record.
type AuditEvent struct {
	ID            string          `json:"id"`
	RequestID     string          `json:"request_id,omitempty"`
	SponsorID     string          `json:"sponsor_id,omitempty"`
	ActingActorID string          `json:"acting_actor_id,omitempty"`
	AuthMode      string          `json:"auth_mode"`
	Action        string          `json:"action"`
	TargetType    string          `json:"target_type,omitempty"`
	TargetID      string          `json:"target_id,omitempty"`
	Decision      string          `json:"decision"` // allowed | denied | queued_for_approval
	Reason        string          `json:"reason,omitempty"`
	DiffJSON      json.RawMessage `json:"diff,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

// InviteCode gates invite-mode human registration.
type InviteCode struct {
	Code      string     `json:"code"`
	CreatedBy string     `json:"created_by"`
	MaxUses   int        `json:"max_uses"`
	Uses      int        `json:"uses"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}
