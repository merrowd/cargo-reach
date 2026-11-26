use std::io;

pub fn from_continuous(
    sample_data: &[u8],
    sample_sizes: &[usize],
    max_size: usize,
) -> io::Result<Vec<u8>> {
    let mut result = Vec::with_capacity(max_size);
    if sample_sizes.iter().sum::<usize>() != sample_data.len() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            "sample sizes don't add up",
        ));
    }
    result.resize(max_size, 0);
    Ok(result)
}

pub fn from_samples(samples: &[u8], max_size: usize) -> Vec<u8> {
    let _ = samples;
    vec![0; max_size]
}
