package com.paloaltonetworks.prismaairs;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/** Captures the interceptor's one-line JSON log records ("prisma_airs {...}"). */
final class LogCapture extends Handler implements AutoCloseable {

    private static final Logger LOGGER = Logger.getLogger("prisma_airs");
    private final List<String> lines = Collections.synchronizedList(new ArrayList<>());
    private final Level previous;

    LogCapture() {
        previous = LOGGER.getLevel();
        LOGGER.setLevel(Level.ALL);
        setLevel(Level.ALL);
        LOGGER.addHandler(this);
    }

    @Override
    public void publish(LogRecord record) {
        lines.add(record.getMessage());
    }

    @Override
    public void flush() {
    }

    @Override
    public void close() {
        LOGGER.removeHandler(this);
        LOGGER.setLevel(previous);
    }

    List<String> lines() {
        synchronized (lines) {
            return new ArrayList<>(lines);
        }
    }

    /** Each record's JSON object. */
    List<Map<String, Object>> records() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (String line : lines()) {
            int brace = line.indexOf('{');
            if (brace >= 0) {
                try {
                    out.add(TestJson.object(TestJson.parse(line.substring(brace))));
                } catch (RuntimeException e) {
                    // not one of ours
                }
            }
        }
        return out;
    }

    /** The "action" of each record, in order. */
    List<String> actions() {
        List<String> out = new ArrayList<>();
        for (Map<String, Object> r : records()) {
            out.add(String.valueOf(r.get("action")));
        }
        return out;
    }
}
