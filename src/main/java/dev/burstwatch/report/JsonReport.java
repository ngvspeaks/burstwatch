package dev.burstwatch.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import dev.burstwatch.rules.Finding;

import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;

/** Machine-readable version of the report. Times are ISO-8601 UTC strings. */
public final class JsonReport {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    public ObjectNode toJson(Analysis a) {
        ObjectNode root = mapper.createObjectNode();
        root.put("events", a.eventCount());
        root.put("sources", a.sourceCount());
        root.put("logStart", a.logStart().map(Object::toString).orElse(null));
        root.put("logEnd", a.logEnd().map(Object::toString).orElse(null));
        ArrayNode flagged = root.putArray("flagged");
        int rank = 1;
        for (SourceReport s : a.sources()) {
            ObjectNode node = flagged.addObject();
            node.put("rank", rank++);
            node.put("source", s.source());
            ArrayNode rules = node.putArray("rules");
            s.rules().forEach(rules::add);
            node.put("firstSeen", s.firstSeen().toString());
            node.put("lastSeen", s.lastSeen().toString());
            node.put("evidenceCount", s.evidenceCount());
            ArrayNode findings = node.putArray("findings");
            for (Finding f : s.findings()) {
                findings.addObject()
                        .put("rule", f.rule())
                        .put("firstSeen", f.firstSeen().toString())
                        .put("lastSeen", f.lastSeen().toString())
                        .put("evidenceCount", f.evidenceCount())
                        .put("reason", f.reason());
            }
        }
        return root;
    }

    public void print(Analysis a, PrintStream out) throws IOException {
        mapper.writeValue(new NonClosing(out), toJson(a));
        out.println();
    }

    /** Stops Jackson from closing System.out. */
    private static final class NonClosing extends OutputStream {
        private final OutputStream delegate;

        NonClosing(OutputStream delegate) {
            this.delegate = delegate;
        }

        @Override
        public void write(int b) throws IOException {
            delegate.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            delegate.write(b, off, len);
        }

        @Override
        public void flush() throws IOException {
            delegate.flush();
        }

        @Override
        public void close() throws IOException {
            delegate.flush();
        }
    }
}
