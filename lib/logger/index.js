/**
 * AuthChainJS Structured Logger
 * @license The MIT License (MIT)
 */

const LEVELS = {
    debug: 10,
    info: 20,
    warn: 30,
    error: 40,
    silent: 100
}

function resolveThreshold() {
    const envLevel = String(process.env.LOG_LEVEL || (process.env.NODE_ENV === 'test' ? 'silent' : 'info')).toLowerCase()
    return LEVELS[envLevel] ?? LEVELS.info
}

function emit(level, event, meta = {}) {
    if (LEVELS[level] < resolveThreshold()) {
        return
    }
    const entry = {
        ts: new Date().toISOString(),
        level,
        event,
        ...meta
    }
    const line = JSON.stringify(entry)
    if (level === 'error') {
        console.error(line)
    } else if (level === 'warn') {
        console.warn(line)
    } else {
        console.log(line)
    }
}

module.exports = {
    debug: (event, meta) => emit('debug', event, meta),
    info: (event, meta) => emit('info', event, meta),
    warn: (event, meta) => emit('warn', event, meta),
    error: (event, meta) => emit('error', event, meta)
}
