package telemetry

import (
	"context"
	"log/slog"
	"os"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
)

// Telemetry holds the logger, OTel tracer/meter, and shutdown hook.
type Telemetry struct {
	Logger   *slog.Logger
	Tracer   trace.Tracer
	Meter    metric.Meter
	Metrics  *Metrics
	Shutdown func(context.Context) error
}

// Metrics holds core AegisPub OTel counters.
type Metrics struct {
	InboundActivities metric.Int64Counter
	InboundRejected   metric.Int64Counter
	InboundIgnored    metric.Int64Counter
	OutboundDelivered metric.Int64Counter
	OutboundFailed    metric.Int64Counter
	GovernanceDenials metric.Int64Counter
	MCPToolCalls      metric.Int64Counter
	WebhookDispatches metric.Int64Counter
	AuthFailed        metric.Int64Counter
}

type traceContextHandler struct {
	slog.Handler
}

func (h *traceContextHandler) Handle(ctx context.Context, r slog.Record) error {
	if span := trace.SpanFromContext(ctx); span != nil {
		sc := span.SpanContext()
		if sc.IsValid() {
			r.AddAttrs(
				slog.String("trace_id", sc.TraceID().String()),
				slog.String("span_id", sc.SpanID().String()),
			)
		}
	}
	return h.Handler.Handle(ctx, r)
}

func (h *traceContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &traceContextHandler{Handler: h.Handler.WithAttrs(attrs)}
}

func (h *traceContextHandler) WithGroup(name string) slog.Handler {
	return &traceContextHandler{Handler: h.Handler.WithGroup(name)}
}

// Init configures structured slog logging and OpenTelemetry (no-op when otlpEndpoint is empty).
func Init(ctx context.Context, serviceName, logFormat, logLevel, otlpEndpoint string) (*Telemetry, error) {
	var level slog.Level
	switch strings.ToLower(logLevel) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: level}
	var baseHandler slog.Handler
	if strings.ToLower(logFormat) == "text" {
		baseHandler = slog.NewTextHandler(os.Stdout, opts)
	} else {
		baseHandler = slog.NewJSONHandler(os.Stdout, opts)
	}
	logger := slog.New(&traceContextHandler{Handler: baseHandler})
	slog.SetDefault(logger)

	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	var shutdownFns []func(context.Context) error

	if otlpEndpoint != "" {
		res, err := resource.New(ctx,
			resource.WithAttributes(
				semconv.ServiceName(serviceName),
				semconv.ServiceVersion(config.Version),
			),
		)
		if err != nil {
			return nil, err
		}

		traceExp, err := otlptracehttp.New(ctx)
		if err != nil {
			return nil, err
		}
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithBatcher(traceExp),
			sdktrace.WithResource(res),
		)
		otel.SetTracerProvider(tp)
		shutdownFns = append(shutdownFns, tp.Shutdown)

		metricExp, err := otlpmetrichttp.New(ctx)
		if err != nil {
			return nil, err
		}
		mp := sdkmetric.NewMeterProvider(
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp)),
			sdkmetric.WithResource(res),
		)
		otel.SetMeterProvider(mp)
		shutdownFns = append(shutdownFns, mp.Shutdown)
	}

	tracer := otel.Tracer(serviceName)
	meter := otel.Meter(serviceName)
	metrics := newMetrics(meter)

	return &Telemetry{
		Logger:  logger,
		Tracer:  tracer,
		Meter:   meter,
		Metrics: metrics,
		Shutdown: func(shutdownCtx context.Context) error {
			var firstErr error
			for _, fn := range shutdownFns {
				if err := fn(shutdownCtx); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			return firstErr
		},
	}, nil
}

func newMetrics(m metric.Meter) *Metrics {
	inAct, _ := m.Int64Counter("aegispub.federation.inbound_activities")
	inRej, _ := m.Int64Counter("aegispub.federation.inbound_rejected")
	inIgn, _ := m.Int64Counter("aegispub.federation.inbound_ignored")
	outDel, _ := m.Int64Counter("aegispub.federation.outbound_delivered")
	outFail, _ := m.Int64Counter("aegispub.federation.outbound_failed")
	govDeny, _ := m.Int64Counter("aegispub.governance.denials")
	mcpCalls, _ := m.Int64Counter("aegispub.mcp.tool_calls")
	whDisp, _ := m.Int64Counter("aegispub.webhooks.dispatches")
	authFail, _ := m.Int64Counter("aegispub.auth.failed")
	return &Metrics{
		InboundActivities: inAct,
		InboundRejected:   inRej,
		InboundIgnored:    inIgn,
		OutboundDelivered: outDel,
		OutboundFailed:    outFail,
		GovernanceDenials: govDeny,
		MCPToolCalls:      mcpCalls,
		WebhookDispatches: whDisp,
		AuthFailed:        authFail,
	}
}
