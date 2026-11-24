/// Сводка по прогонам: среднее, выборочная дисперсия, отклонение, минимум, максимум.
pub struct Summary {
    pub runs: usize,
    pub mean: f64,
    pub variance: f64,
    pub std_dev: f64,
    pub min: f64,
    pub max: f64,
}

impl Summary {
    pub fn of(values: &[f64]) -> Self {
        let n = values.len();
        let mean = values.iter().sum::<f64>() / n as f64;
        // Выборочная дисперсия (n - 1); для одного прогона — 0.
        let variance = if n > 1 {
            values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1) as f64
        } else {
            0.0
        };
        Self {
            runs: n,
            mean,
            variance,
            std_dev: variance.sqrt(),
            min: values.iter().copied().fold(f64::INFINITY, f64::min),
            max: values.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        }
    }

    /// Коэффициент вариации, %.
    pub fn cv_percent(&self) -> f64 {
        if self.mean == 0.0 {
            0.0
        } else {
            100.0 * self.std_dev / self.mean
        }
    }
}

/// Строка результата для итоговой таблицы.
pub struct Row {
    pub test: String,
    /// Параметры стенда, отличающиеся между строками (пусто — по умолчанию).
    pub config: String,
    /// Протокол: `securechat` или `tls`.
    pub protocol: &'static str,
    pub suite: String,
    pub unit: &'static str,
    pub summary: Summary,
}

fn num(v: f64) -> String {
    if v.abs() >= 100.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.2}")
    }
}

/// Итоговая таблица в Markdown.
pub fn print_table(rows: &[Row]) {
    println!();
    // Колонка параметров стенда — только если они перебирались.
    let with_config = rows.iter().any(|r| !r.config.is_empty());
    let (head, rule) = if with_config {
        ("| Config ", "|--------")
    } else {
        ("", "")
    };
    // Колонка протокола — только если в замерах есть TLS.
    let with_protocol = rows.iter().any(|r| r.protocol != "securechat");
    let (phead, prule) = if with_protocol {
        ("| Protocol ", "|----------")
    } else {
        ("", "")
    };
    println!(
        "{head}{phead}| Test | Suite | Unit | Runs | Mean | Variance | Std dev | CV | Min | Max |"
    );
    println!(
        "{rule}{prule}|------|-------|------|------|------|----------|---------|----|-----|-----|"
    );
    for r in rows {
        let s = &r.summary;
        if with_config {
            let config = if r.config.is_empty() { "-" } else { &r.config };
            print!("| {config} ");
        }
        if with_protocol {
            print!("| {} ", r.protocol);
        }
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {:.1}% | {} | {} |",
            r.test,
            r.suite,
            r.unit,
            s.runs,
            num(s.mean),
            num(s.variance),
            num(s.std_dev),
            s.cv_percent(),
            num(s.min),
            num(s.max)
        );
    }
}
