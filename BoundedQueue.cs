using System;

namespace WifiAnalyzerPro
{
    // ═══════════════════════════════════════════════════════════
    // BoundedQueue<T> — Säikeenturvallinen ring buffer
    // ═══════════════════════════════════════════════════════════

    /// <summary>
    /// Säikeenturvallinen, kooltaan rajattu jono joka hylkää
    /// vanhimman alkion kun kapasiteetti ylittyy.
    ///
    /// Korvaa ConcurrentQueue + "while(Count > N) TryDequeue()" -patternin
    /// joka ei ole atomiinen ja voi ylittää rajan samanaikaisessa käytössä.
    ///
    /// Käytetään kaikissa engine:n hälytysjoneissa:
    ///   _arpAlerts, _ja3Results, _dnsTunnelAlerts, _rogueDhcpAlerts, _correlatedAlerts
    /// </summary>
    public sealed class BoundedQueue<T>
    {
        private readonly T[]    _buffer;
        private readonly int    _capacity;
        private          int    _head;   // seuraavan kirjoituksen paikka
        private          int    _count;
        private readonly object _lock = new object();

        public BoundedQueue(int capacity)
        {
            if (capacity <= 0) throw new ArgumentOutOfRangeException(nameof(capacity));
            _capacity = capacity;
            _buffer   = new T[capacity];
        }

        public int Count    { get { lock (_lock) return _count; } }
        public int Capacity => _capacity;

        /// <summary>
        /// Lisää alkio. Jos kapasiteetti täynnä, vanhin ylikirjoitetaan.
        /// Koskaan ei heitä poikkeusta — ei blokaa.
        /// </summary>
        public void Enqueue(T item)
        {
            lock (_lock)
            {
                _buffer[_head] = item;
                _head = (_head + 1) % _capacity;
                if (_count < _capacity) _count++;
                // Jos _count == _capacity → ylikirjoitettiin vanhin (ring buffer)
            }
        }

        /// <summary>Palauttaa jäljellä olevan sisällön vanhimmasta uusimpaan.</summary>
        public T[] ToArray()
        {
            lock (_lock)
            {
                if (_count == 0) return Array.Empty<T>();
                var result = new T[_count];
                int tail   = (_head - _count + _capacity) % _capacity;
                for (int i = 0; i < _count; i++)
                    result[i] = _buffer[(tail + i) % _capacity];
                return result;
            }
        }

        /// <summary>Palauttaa viimeiset N alkiota (uusimmat).</summary>
        public T[] TailOf(int n)
        {
            lock (_lock)
            {
                int take = Math.Min(n, _count);
                if (take == 0) return Array.Empty<T>();
                var result = new T[take];
                int tail   = (_head - take + _capacity) % _capacity;
                for (int i = 0; i < take; i++)
                    result[i] = _buffer[(tail + i) % _capacity];
                return result;
            }
        }

        public void Clear() { lock (_lock) { _count = 0; _head = 0; } }
    }
}
